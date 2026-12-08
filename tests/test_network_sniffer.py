import importlib.util
import unittest
from unittest.mock import patch

if importlib.util.find_spec("scapy") is None:
    raise unittest.SkipTest("Scapy is installed from requirements.txt in the test environment")

import network_sniffer as sniffer


class FakePacket:
    def __init__(self, layers=None):
        self.layers = layers or {}

    def haslayer(self, layer):
        return layer in self.layers

    def __getitem__(self, layer):
        return self.layers[layer]


class NetworkSnifferTests(unittest.TestCase):
    def test_decode_bytes_with_invalid_utf8(self):
        self.assertEqual(sniffer.decode_value(b"test\xff"), "test\ufffd")

    def test_decode_none(self):
        self.assertEqual(sniffer.decode_value(None), "")

    def test_validate_ipv4_accepts_valid_address(self):
        self.assertEqual(sniffer.validate_ipv4("192.168.1.1"), "192.168.1.1")

    def test_validate_ipv4_rejects_invalid_address(self):
        with self.assertRaises(ValueError):
            sniffer.validate_ipv4("not-an-ip")

    def test_validate_ipv4_rejects_ipv6(self):
        with self.assertRaises(ValueError):
            sniffer.validate_ipv4("2001:db8::1")

    @patch.object(sniffer.scapy.conf.route, "route", return_value=("eth0", "0.0.0.0", "192.168.1.1"))
    def test_gateway_detection_returns_gateway_string(self, _route):
        self.assertEqual(sniffer.get_gateway_ip(), "192.168.1.1")

    @patch.object(sniffer.scapy.conf.route, "route", return_value=("eth0", "0.0.0.0", "0.0.0.0"))
    def test_gateway_detection_rejects_missing_gateway(self, _route):
        with self.assertRaises(RuntimeError):
            sniffer.get_gateway_ip()

    def test_dns_query_is_counted(self):
        packet = FakePacket({sniffer.scapy.DNSQR: type("DNS", (), {"qname": b"example.org."})()})
        analyzer = sniffer.TrafficAnalyzer()
        analyzer.process_packet(packet)
        self.assertEqual(analyzer.snapshot()["dns_queries"], [("example.org", 1)])
        self.assertEqual(analyzer.snapshot()["packets"], {"DNS": 1})

    def test_http_request_records_host_and_strips_query_parameters(self):
        request = type("HTTPRequest", (), {
            "Host": b"example.org",
            "Path": b"/status?access_token=secret-value",
        })()
        packet = FakePacket({sniffer.http.HTTPRequest: request})
        analyzer = sniffer.TrafficAnalyzer()
        with self.assertLogs("network_sniffer", level="INFO") as captured:
            analyzer.process_packet(packet)
        output = " ".join(captured.output)
        self.assertIn("example.org/status", output)
        self.assertNotIn("secret-value", output)
        self.assertEqual(analyzer.snapshot()["http_hosts"], [("example.org", 1)])
        self.assertEqual(analyzer.snapshot()["packets"], {"HTTP": 1})

    def test_arp_lab_rejects_same_target_and_gateway(self):
        with patch.object(sniffer.scapy, "getmacbyip", return_value="00:11:22:33:44:55"):
            with self.assertRaises(ValueError):
                sniffer.ARPLabTest("192.168.1.1", "192.168.1.1", "eth0")

    def test_argument_parser_supports_arp_test_mode(self):
        args = sniffer.build_argument_parser().parse_args(
            ["--arp-test", "--target", "192.168.1.25", "--gateway", "192.168.1.1"]
        )
        self.assertTrue(args.arp_test)
        self.assertEqual(args.target, "192.168.1.25")


if __name__ == "__main__":
    unittest.main()
