import ast
import unittest
from pathlib import Path
from types import SimpleNamespace, MethodType
from typing import Dict, Any
from unittest.mock import Mock

from flask import Flask, jsonify, request


ROOT = Path(__file__).resolve().parents[1]

PAY = "pay_LocalBackend001"
SUB = "sub_LocalBackend001"

VERIFY = "/api/cloud/billing/checkout/verify"
FAILURE = "/api/cloud/billing/checkout/failure"


class MockSupabaseError(Exception):
    def __init__(self, message, status_code, error_code):
        self.message = message
        self.status_code = status_code
        self.error_code = error_code


def load_function(path, name, namespace):
    tree = ast.parse(path.read_text(encoding="utf-8"))

    matches = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and node.name == name
    ]

    if len(matches) != 1:
        raise RuntimeError(f"Unexpected function: {name}")

    fn = matches[0]
    fn.decorator_list = []

    module = ast.Module(body=[fn], type_ignores=[])
    ast.fix_missing_locations(module)

    exec(compile(module, str(path), "exec"), namespace)

    return namespace[name]


class TestPhase6DBackendContract(unittest.TestCase):

    def setUp(self):
        self.app = Flask(__name__)
        self.app.testing = True

        self.csrf = Mock(return_value=True)
        self.rate = Mock(return_value=(True, 0))
        self.gate = Mock(return_value=None)

        self.client = SimpleNamespace(
            config=SimpleNamespace(
                billing_checkout_endpoint="https://mock.invalid"
            ),
            _request_json=Mock(),
            _auth_headers=Mock(return_value={}),
        )

        for name in (
            "verify_razorpay_payment",
            "record_razorpay_payment_failure",
        ):
            fn = load_function(
                ROOT / "cloud/supabase_client.py",
                name,
                {"Dict": Dict, "Any": Any},
            )
            setattr(self.client, name, MethodType(fn, self.client))

        namespace = {
            "request": request,
            "jsonify": jsonify,
            "_validate_csrf": self.csrf,
            "_check_rate_limit": self.rate,
            "_check_billing_runtime_gate": self.gate,
            "_get_client": lambda: self.client,
            "get_valid_cloud_session": lambda: {
                "user": {"id": "local-test-owner"},
                "access_token": "mock-token",
            },
            "is_valid_razorpay_payment_id":
                lambda x: x == PAY,
            "is_valid_razorpay_subscription_id":
                lambda x: x == SUB,
            "is_valid_hex_sha256":
                lambda x: x == "a" * 64,
            "SupabaseError": MockSupabaseError,
        }

        for route, name in (
            (VERIFY, "api_cloud_billing_checkout_verify"),
            (FAILURE, "api_cloud_billing_checkout_failure"),
        ):
            fn = load_function(
                ROOT / "cloud/web.py",
                name,
                namespace,
            )

            self.app.add_url_rule(
                route, view_func=fn, methods=["POST"]
            )

        self.http = self.app.test_client()

    def post_verify(self):
        return self.http.post(VERIFY, json={
            "razorpay_payment_id": PAY,
            "razorpay_subscription_id": SUB,
            "razorpay_signature": "a" * 64,
        })

    def post_failure(self):
        return self.http.post(FAILURE, json={
            "razorpay_subscription_id": SUB,
            "razorpay_payment_id": PAY,
            "error_code": "MOCK_FAILURE",
        })

    def set_response(self, payload):
        self.client._request_json.return_value = (
            200, {}, payload
        )

    def test_advisory_failure_preserved(self):
        payload = {
            "recorded": False,
            "verification_pending": True,
            "subscription_unchanged": True,
        }

        self.set_response(payload)
        res = self.post_failure()

        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json(), payload)

        args = self.client._request_json.call_args.kwargs
        self.assertEqual(
            args["payload"]["action"], "record_failure"
        )

    def test_verified_capture_preserved(self):
        payload = {
            "verified": True,
            "payment_status": "CAPTURED",
            "subscription_status": "ACTIVE",
            "provider_payment_id": PAY,
            "provider_subscription_id": SUB,
            "already_processed": False,
        }

        self.set_response(payload)
        res = self.post_verify()

        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json(), payload)

    def test_historical_replay_preserved(self):
        payload = {
            "verified": True,
            "payment_status": "REFUNDED",
            "subscription_status": "EXPIRED",
            "already_processed": True,
        }

        self.set_response(payload)
        res = self.post_verify()

        self.assertEqual(res.get_json(), payload)

    def test_verification_outage_preserved(self):
        self.client._request_json.side_effect = (
            MockSupabaseError(
                "Provider unavailable",
                503,
                "PROVIDER_VERIFICATION_UNAVAILABLE",
            )
        )

        res = self.post_verify()

        self.assertEqual(res.status_code, 503)
        self.assertEqual(
            res.get_json()["error_code"],
            "PROVIDER_VERIFICATION_UNAVAILABLE",
        )

    def test_failure_outage_preserved(self):
        self.client._request_json.side_effect = (
            MockSupabaseError(
                "Temporarily unavailable",
                503,
                "BILLING_DATABASE_UNAVAILABLE",
            )
        )

        res = self.post_failure()

        self.assertEqual(res.status_code, 503)
        self.assertEqual(
            res.get_json()["error_code"],
            "BILLING_DATABASE_UNAVAILABLE",
        )

    def test_invalid_csrf_blocks_provider_request(self):
        self.csrf.return_value = False

        self.assertEqual(self.post_verify().status_code, 400)
        self.assertEqual(self.post_failure().status_code, 400)

        self.client._request_json.assert_not_called()

    def test_runtime_gate_blocks_provider_request(self):
        self.gate.side_effect = lambda *a, **kw: (
            jsonify({"error": "Billing disabled"}), 403
        )

        self.assertEqual(self.post_verify().status_code, 403)
        self.assertEqual(self.post_failure().status_code, 403)

        self.client._request_json.assert_not_called()

    def test_rate_limit_blocks_provider_request(self):
        self.rate.return_value = (False, 30)

        res = self.post_verify()

        self.assertEqual(res.status_code, 429)
        self.assertEqual(res.headers["Retry-After"], "30")

        self.client._request_json.assert_not_called()

    def test_invalid_identity_blocks_provider_request(self):
        res = self.http.post(VERIFY, json={
            "razorpay_payment_id": "invalid",
            "razorpay_subscription_id": SUB,
            "razorpay_signature": "invalid",
        })

        self.assertEqual(res.status_code, 400)
        self.client._request_json.assert_not_called()


if __name__ == "__main__":
    unittest.main()
