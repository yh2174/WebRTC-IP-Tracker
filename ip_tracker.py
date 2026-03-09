"""
Discord 음성통화 IP 노출 테스트 도구
====================================
디스코드 통화 중 상대방의 실제 공인 IP가 STUN/UDP 패킷에 노출되는지 확인합니다.

사전 준비:
  1. Python 3.10+
  2. Npcap 설치 (https://npcap.com/) — Windows 패킷 캡처에 필수
  3. pip install -r requirements.txt
  4. 관리자 권한으로 실행 (패킷 캡처에 필요)

사용법:
  python ip_tracker.py
"""

import sys
import time
import struct
import socket
import threading
from datetime import datetime
from collections import defaultdict
from typing import Optional

try:
    import requests
except ImportError:
    print("[!] requests 패키지 필요: pip install requests")
    sys.exit(1)

try:
    from scapy.all import sniff, UDP, IP, conf
except ImportError:
    print("[!] scapy 패키지 필요: pip install scapy")
    print("[!] Windows에서는 Npcap도 필요: https://npcap.com/")
    sys.exit(1)

# ──────────────────────────────────────────────
# STUN 프로토콜 상수 (RFC 5389)
# ──────────────────────────────────────────────
STUN_MAGIC_COOKIE = 0x2112A442

STUN_MSG_TYPES = {
    0x0001: "Binding Request",
    0x0101: "Binding Success Response",
    0x0111: "Binding Error Response",
}

STUN_ATTR_MAPPED_ADDRESS = 0x0001
STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020


class StunParser:
    """STUN 프로토콜 패킷 파서 (RFC 5389)"""

    @staticmethod
    def is_stun(data: bytes) -> bool:
        if len(data) < 20:
            return False
        if (data[0] >> 6) != 0:
            return False
        magic = struct.unpack("!I", data[4:8])[0]
        return magic == STUN_MAGIC_COOKIE

    @staticmethod
    def parse(data: bytes) -> Optional[dict]:
        if not StunParser.is_stun(data):
            return None

        msg_type = struct.unpack("!H", data[0:2])[0]
        msg_len = struct.unpack("!H", data[2:4])[0]

        result = {
            "type": msg_type,
            "type_name": STUN_MSG_TYPES.get(msg_type, f"Unknown(0x{msg_type:04x})"),
            "addresses": [],
        }

        offset = 20
        end = min(20 + msg_len, len(data))

        while offset + 4 <= end:
            attr_type = struct.unpack("!H", data[offset:offset + 2])[0]
            attr_len = struct.unpack("!H", data[offset + 2:offset + 4])[0]

            if offset + 4 + attr_len > len(data):
                break

            attr_data = data[offset + 4:offset + 4 + attr_len]

            if attr_type == STUN_ATTR_MAPPED_ADDRESS and len(attr_data) >= 8:
                family = attr_data[1]
                port = struct.unpack("!H", attr_data[2:4])[0]
                if family == 0x01:
                    ip = socket.inet_ntoa(attr_data[4:8])
                    result["addresses"].append({
                        "attr": "MAPPED-ADDRESS",
                        "ip": ip,
                        "port": port,
                    })

            elif attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS and len(attr_data) >= 8:
                family = attr_data[1]
                xport = struct.unpack("!H", attr_data[2:4])[0]
                port = xport ^ 0x2112
                if family == 0x01:
                    xip = struct.unpack("!I", attr_data[4:8])[0]
                    ip_int = xip ^ STUN_MAGIC_COOKIE
                    ip = socket.inet_ntoa(struct.pack("!I", ip_int))
                    result["addresses"].append({
                        "attr": "XOR-MAPPED-ADDRESS",
                        "ip": ip,
                        "port": port,
                    })

            # 다음 속성으로 이동 (4바이트 정렬)
            padded = attr_len + (4 - attr_len % 4) % 4
            offset += 4 + padded

        return result


class DiscordIPTracker:
    """디스코드 음성통화 IP 노출 테스트"""

    def __init__(self):
        self.my_public_ip: Optional[str] = None
        self.partner_ip: Optional[str] = None
        self.captured_ips: dict = defaultdict(lambda: {
            "count": 0,
            "first_seen": None,
            "last_seen": None,
            "is_stun": False,
            "stun_details": [],
        })
        self.stun_messages: list = []
        self.packet_count = 0
        self.udp_count = 0
        self.stun_count = 0
        self.running = False
        self._lock = threading.Lock()

    # ── 공인 IP 조회 ──────────────────────────

    @staticmethod
    def get_public_ip() -> Optional[str]:
        for url in [
            "https://api.ipify.org",
            "https://ifconfig.me/ip",
            "https://icanhazip.com",
        ]:
            try:
                resp = requests.get(url, timeout=5)
                if resp.status_code == 200:
                    return resp.text.strip()
            except Exception:
                continue
        return None

    # ── 인터페이스 목록 ────────────────────────

    @staticmethod
    def list_interfaces() -> list:
        iface_list = []

        try:
            from scapy.arch.windows import get_windows_if_list
            win_ifaces = get_windows_if_list()
            for i, iface in enumerate(win_ifaces):
                desc = iface.get("description", "Unknown")
                name = iface.get("name", "")
                ips = iface.get("ips", [])
                ipv4 = [ip for ip in ips if isinstance(ip, str) and "." in ip]
                iface_list.append({"name": name, "description": desc, "ipv4": ipv4})
                ip_str = ", ".join(ipv4) if ipv4 else "IP 없음"
                print(f"  [{i}] {desc}")
                print(f"      IP: {ip_str}")
            return iface_list
        except Exception:
            pass

        if hasattr(conf, "ifaces"):
            for i, (key, iface) in enumerate(conf.ifaces.items()):
                desc = getattr(iface, "description", str(key))
                ip = getattr(iface, "ip", "N/A")
                iface_list.append({"name": key, "description": desc, "ipv4": [ip] if ip else []})
                print(f"  [{i}] {desc} (IP: {ip})")

        return iface_list

    # ── 패킷 핸들러 ───────────────────────────

    def _handle_packet(self, pkt):
        self.packet_count += 1

        if not pkt.haslayer(UDP) or not pkt.haslayer(IP):
            return

        self.udp_count += 1

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport
        payload = bytes(pkt[UDP].payload)
        now = datetime.now()

        for ip in (src_ip, dst_ip):
            if ip == "0.0.0.0" or ip.startswith("127."):
                continue
            with self._lock:
                entry = self.captured_ips[ip]
                entry["count"] += 1
                if entry["first_seen"] is None:
                    entry["first_seen"] = now
                entry["last_seen"] = now

        if len(payload) < 20:
            return

        stun = StunParser.parse(payload)
        if stun is None:
            return

        self.stun_count += 1
        ts = now.strftime("%H:%M:%S.%f")[:-3]

        msg = {
            "time": ts,
            "src": f"{src_ip}:{src_port}",
            "dst": f"{dst_ip}:{dst_port}",
            "type": stun["type_name"],
            "addresses": stun["addresses"],
        }

        with self._lock:
            self.stun_messages.append(msg)
            for addr in stun["addresses"]:
                ip = addr["ip"]
                self.captured_ips[ip]["is_stun"] = True
                self.captured_ips[ip]["stun_details"].append(
                    f'{ts} {stun["type_name"]} -> {addr["attr"]} {ip}:{addr["port"]}'
                )

        self._print_stun_realtime(msg)

    # ── 실시간 STUN 출력 ──────────────────────

    def _print_stun_realtime(self, msg: dict):
        partner_hit = False

        print(f"\n  +-- STUN {msg['type']} {'=' * 30}")
        print(f"  | 시각 : {msg['time']}")
        print(f"  | 경로 : {msg['src']}  ->  {msg['dst']}")

        for addr in msg["addresses"]:
            ip = addr["ip"]
            tag = ""
            if self.partner_ip and ip == self.partner_ip:
                tag = "  <<< 상대방 IP 일치!!"
                partner_hit = True
            elif self.my_public_ip and ip == self.my_public_ip:
                tag = "  (내 공인 IP)"
            print(f"  | {addr['attr']}: {ip}:{addr['port']}{tag}")

        print(f"  +{'=' * 50}")

        if partner_hit:
            print()
            print("  !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
            print("  !! 상대방의 실제 공인 IP가 STUN 패킷에서 발견됨 !!")
            print("  !! -> IP 노출 위험이 확인되었습니다              !!")
            print("  !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
            print()

    # ── 상태 출력 스레드 ──────────────────────

    def _status_loop(self):
        while self.running:
            time.sleep(5)
            if not self.running:
                break
            with self._lock:
                unique = len(self.captured_ips)
            print(
                f"\n  ... [상태] 패킷:{self.packet_count}  "
                f"UDP:{self.udp_count}  STUN:{self.stun_count}  고유IP:{unique}"
            )

    # ── 결과 요약 ─────────────────────────────

    def _print_summary(self):
        print()
        print("=" * 70)
        print("                       캡 처  결 과  요 약")
        print("=" * 70)
        print(f"  총 패킷 : {self.packet_count}")
        print(f"  UDP     : {self.udp_count}")
        print(f"  STUN    : {self.stun_count}")
        print(f"  내 공인 IP  : {self.my_public_ip or '확인 불가'}")
        print(f"  상대방 IP   : {self.partner_ip or '미입력'}")
        print("-" * 70)

        with self._lock:
            sorted_ips = sorted(
                self.captured_ips.items(),
                key=lambda x: (-int(x[1]["is_stun"]), -x[1]["count"]),
            )

        if not sorted_ips:
            print("  캡처된 IP가 없습니다.")
            print("=" * 70)
            return

        print()
        header = f"  {'IP 주소':<22} {'패킷수':>8} {'STUN':>6}  {'판정'}"
        print(header)
        print(f"  {'-' * 22} {'-' * 8} {'-' * 6}  {'-' * 24}")

        partner_in_stun = False
        partner_in_udp = False

        for ip, info in sorted_ips:
            label = ""
            if self.my_public_ip and ip == self.my_public_ip:
                label = "<- 내 공인 IP"
            elif self.partner_ip and ip == self.partner_ip:
                if info["is_stun"]:
                    label = "<- !! 상대방 IP (STUN)"
                    partner_in_stun = True
                else:
                    label = "<- 상대방 IP (UDP)"
                    partner_in_udp = True
            elif self._is_private(ip):
                label = "(사설 IP)"

            stun_mark = "  O" if info["is_stun"] else ""
            print(f"  {ip:<22} {info['count']:>8} {stun_mark:>6}  {label}")

        print("-" * 70)

        # ── 최종 판정 ──
        print()
        print("  +===================================================+")

        if self.partner_ip:
            if partner_in_stun:
                print("  |  판정: !! 상대방 공인 IP가 STUN에서 노출됨       |")
                print("  |  -> P2P 연결로 IP가 직접 전달되고 있습니다.      |")
                print("  |  -> VPN 사용을 강력히 권장합니다.                |")
            elif partner_in_udp:
                print("  |  판정: ! 상대방 IP가 UDP 트래픽에서 발견됨       |")
                print("  |  -> STUN은 아니지만 직접 통신 흔적이 있습니다.   |")
                print("  |  -> 추가 분석이 필요합니다.                      |")
            else:
                print("  |  판정: OK - 상대방 공인 IP가 발견되지 않음       |")
                print("  |  -> 디스코드 서버가 트래픽을 중계하고 있습니다.  |")
                print("  |  -> 상대방 IP가 직접 노출되지 않는 것으로 보임   |")
        else:
            print("  |  상대방 IP 미입력 -> 자동 판정 불가              |")
            print("  |  위 IP 목록에서 직접 확인하세요.                 |")

        print("  +===================================================+")

        # ── STUN 상세 ──
        if self.stun_messages:
            print(f"\n  STUN 메시지 상세 로그 ({len(self.stun_messages)}건)")
            print("-" * 70)
            for msg in self.stun_messages:
                print(f"  [{msg['time']}] {msg['type']}")
                print(f"    {msg['src']}  ->  {msg['dst']}")
                for addr in msg["addresses"]:
                    tag = ""
                    if self.partner_ip and addr["ip"] == self.partner_ip:
                        tag = " <<< 상대방!!"
                    elif self.my_public_ip and addr["ip"] == self.my_public_ip:
                        tag = " (나)"
                    print(f"    {addr['attr']}: {addr['ip']}:{addr['port']}{tag}")
            print()

    @staticmethod
    def _is_private(ip: str) -> bool:
        return (
            ip.startswith("10.")
            or ip.startswith("192.168.")
            or ip.startswith("172.16.") or ip.startswith("172.17.")
            or ip.startswith("172.18.") or ip.startswith("172.19.")
            or ip.startswith("172.2") or ip.startswith("172.3")
        )

    # ── 메인 실행 ─────────────────────────────

    def run(self):
        print()
        print("=" * 70)
        print("     Discord 음성통화 IP 노출 테스트 도구")
        print("     STUN/WebRTC 패킷 분석으로 IP 추적 여부 확인")
        print("=" * 70)

        # Step 1 — 내 공인 IP 확인
        print("\n[1/4] 내 공인 IP 확인 중...")
        self.my_public_ip = self.get_public_ip()
        if self.my_public_ip:
            print(f"       -> 내 공인 IP: {self.my_public_ip}")
            print(f"       -> 이 IP를 상대방 노트북에서 입력하세요.")
        else:
            print("       -> 공인 IP를 확인할 수 없습니다. (인터넷 연결 확인)")

        # Step 2 — 상대방 IP 입력
        print(f"\n[2/4] 상대방 공인 IP 입력")
        print("       상대방 노트북에서도 이 도구를 실행하면 공인 IP가 표시됩니다.")
        raw = input("       상대방 공인 IP (모르면 Enter로 스킵): ").strip()
        self.partner_ip = raw if raw else None
        if self.partner_ip:
            print(f"       -> 상대방 IP: {self.partner_ip}")
        else:
            print("       -> 스킵됨. 캡처 후 수동으로 확인합니다.")

        # Step 3 — 인터페이스 선택
        print(f"\n[3/4] 네트워크 인터페이스 선택")
        print("-" * 60)
        ifaces = self.list_interfaces()
        print("-" * 60)

        if not ifaces:
            print("  인터페이스를 찾을 수 없습니다.")
            print("  Npcap이 설치되어 있는지 확인하세요: https://npcap.com/")
            return

        selected_iface = None
        try:
            idx = int(input("  인터페이스 번호 선택: ").strip())
            if 0 <= idx < len(ifaces):
                selected_iface = ifaces[idx]["name"]
                print(f"  -> 선택됨: {ifaces[idx]['description']}")
            else:
                print("  -> 범위 밖. 기본 인터페이스 사용.")
        except (ValueError, IndexError):
            print("  -> 기본 인터페이스를 사용합니다.")

        # Step 4 — 캡처 시작
        print()
        print("=" * 70)
        print("  [4/4] 패킷 캡처 시작!")
        print()
        print("  >>> 지금 디스코드에서 음성통화를 시작하세요 <<<")
        print("  >>> 통화 연결 후 30초~1분 정도 유지하세요     <<<")
        print("  >>> 캡처 중단: Ctrl+C                         <<<")
        print("=" * 70)

        self.running = True

        status_thread = threading.Thread(target=self._status_loop, daemon=True)
        status_thread.start()

        sniff_kwargs = {
            "prn": self._handle_packet,
            "filter": "udp",
            "store": False,
        }
        if selected_iface:
            sniff_kwargs["iface"] = selected_iface

        try:
            sniff(**sniff_kwargs)
        except KeyboardInterrupt:
            pass
        except PermissionError:
            print("\n  !! 관리자 권한이 필요합니다!")
            print("  -> 명령 프롬프트를 '관리자 권한으로 실행' 하세요.")
            return
        except OSError as e:
            if "Npcap" in str(e) or "pcap" in str(e).lower():
                print(f"\n  !! Npcap이 설치되어 있지 않습니다.")
                print("  -> https://npcap.com/ 에서 다운로드하세요.")
            else:
                print(f"\n  !! 캡처 오류: {e}")
            return
        finally:
            self.running = False

        self._print_summary()


def main():
    tracker = DiscordIPTracker()
    tracker.run()


if __name__ == "__main__":
    main()
