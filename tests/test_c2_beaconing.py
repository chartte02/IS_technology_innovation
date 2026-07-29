#!/usr/bin/env python3
"""Tests for C2 beaconing anomaly detection."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from core.anomaly_detector import AnomalyDetector
from core.protocol_parser import AppProtocol


def make_packet(timestamp: float, dst_ip: str = '203.0.113.20') -> dict:
    return {
        'src_ip': '192.168.1.50',
        'dst_ip': dst_ip,
        'src_port': 50000,
        'dst_port': 443,
        'flags': 0x18,
        'payload': b'GET /checkin HTTP/1.1\r\nHost: example.com\r\n\r\n',
        'payload_len': 42,
        'app_protocol': AppProtocol.HTTPS,
        'timestamp': timestamp,
    }


def test_regular_beacon_detected() -> bool:
    detector = AnomalyDetector(config={
        'bucket_size': 3600,
        'c2_beaconing': {
            'min_events': 5,
            'min_duration': 40,
            'min_interval': 5,
            'max_cv': 0.20,
            'alert_cooldown': 0,
        },
    })

    try:
        for t in [1000, 1010, 1020, 1030, 1040, 1050]:
            detector.update(make_packet(t))

        alerts = detector.check_all()
        c2_alerts = [a for a in alerts if a['type'] == 'c2_beaconing']
        if not c2_alerts:
            return False

        detail = c2_alerts[0]['detail']
        return (
            detail['event_count'] == 6
            and abs(detail['mean_interval'] - 10.0) < 0.01
            and detail['coefficient_of_variation'] <= 0.20
        )
    finally:
        detector._running = False


def test_irregular_traffic_ignored() -> bool:
    detector = AnomalyDetector(config={
        'bucket_size': 3600,
        'c2_beaconing': {
            'min_events': 5,
            'min_duration': 40,
            'min_interval': 5,
            'max_cv': 0.20,
            'alert_cooldown': 0,
        },
    })

    try:
        for t in [1000, 1007, 1031, 1040, 1098, 1103]:
            detector.update(make_packet(t, dst_ip='203.0.113.30'))

        alerts = detector.check_all()
        return not any(a['type'] == 'c2_beaconing' for a in alerts)
    finally:
        detector._running = False


def run_all() -> bool:
    tests = [
        ('Regular beacon detected', test_regular_beacon_detected),
        ('Irregular traffic ignored', test_irregular_traffic_ignored),
    ]

    passed = 0
    for name, func in tests:
        ok = func()
        print(f'{name}: {"PASS" if ok else "FAIL"}')
        passed += int(ok)

    print(f'Result: {passed}/{len(tests)} passed')
    return passed == len(tests)


if __name__ == '__main__':
    raise SystemExit(0 if run_all() else 1)
