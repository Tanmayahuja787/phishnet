from typing import List, Optional
from app.models.schemas import DemoScenario, MessageChannel

DEMO_SCENARIOS: List[DemoScenario] = [
    DemoScenario(
        id="demo-legit-bank",
        title="Legitimate Bank Notification",
        category="Legitimate",
        expected_level="SAFE",
        channel=MessageChannel.SMS,
        sender="AD-HDFCBK",
        subject=None,
        content=(
            "Rs. 1,249.00 spent on HDFC Bank Card ending 4821 at FRESH MART on 24-12-26. "
            "Avl Limit: Rs. 84,751.00. If you did not authorize this transaction, call the "
            "number on the back of your card. Do not share your OTP or PIN with anyone."
        ),
        description="A typical genuine transactional bank alert with no links and a clear safety reminder.",
    ),
    DemoScenario(
        id="demo-fake-kyc",
        title="Fake Bank KYC Update",
        category="Credential Phishing",
        expected_level="HIGH RISK",
        channel=MessageChannel.SMS,
        sender="+91-9876500123",
        subject=None,
        content=(
            "URGENT: Dear customer, your SBI YONO account will be suspended within 24 hours "
            "due to pending KYC verification. Update your PAN card and OTP immediately to avoid "
            "permanent blockage: http://sbi-kyc-update-secure.xyz/login?ref=9921"
        ),
        url="http://sbi-kyc-update-secure.xyz/login?ref=9921",
        description="Classic banking KYC phishing combining urgency, suspension threat, OTP request, and a lookalike domain.",
    ),
    DemoScenario(
        id="demo-parcel-scam",
        title="Fraudulent Parcel Delivery",
        category="Payment Fraud",
        expected_level="HIGH RISK",
        channel=MessageChannel.WHATSAPP,
        sender="DHL-Express-Alert",
        subject=None,
        content=(
            "Final Notice: Your DHL parcel could not be delivered due to an incomplete address. "
            "Please pay Rs. 49 re-delivery fee and confirm your card number within 12 hours at "
            "https://dhl-parcel-redelivery.top/pay/confirm or it will be returned."
        ),
        url="https://dhl-parcel-redelivery.top/pay/confirm",
        description="Impersonates a major courier service to harvest payment details using a small-fee lure.",
    ),
    DemoScenario(
        id="demo-prize-scam",
        title="Fake Prize-Winning Notification",
        category="Prize / Lottery Scam",
        expected_level="HIGH RISK",
        channel=MessageChannel.WHATSAPP,
        sender="+1-555-019-8842",
        subject=None,
        content=(
            "Congratulations! You have won a cash prize of $50,000 in the International Lucky Draw! "
            "Act now to claim your reward before it expires today. Send a small processing fee of "
            "$199 via gift card or click http://claim-mega-bonus.click/winner?id=7741"
        ),
        url="http://claim-mega-bonus.click/winner?id=7741",
        description="Advance-fee lottery scam promising unrealistic rewards in exchange for an upfront fee.",
    ),
    DemoScenario(
        id="demo-account-verify",
        title="Suspicious Account Verification Email",
        category="Brand Impersonation",
        expected_level="HIGH RISK",
        channel=MessageChannel.EMAIL,
        sender="security-alerts@gmail.com",
        subject="Action Required: Unauthorized access detected on your PayPal account",
        content=(
            "Dear valued member,\n\n"
            "We detected unauthorized access to your PayPal account. For your protection, "
            "your account has been temporarily locked. Kindly click the link below within 2 hours "
            "to verify your login credentials and confirm your password:\n"
            "https://paypa1-security-check.online/signin/auth\n\n"
            "Regards,\nPayPal Security Team"
        ),
        url="https://paypa1-security-check.online/signin/auth",
        description="Spoofed webmail sender impersonating PayPal with a homograph lookalike domain ('paypa1').",
    ),
]


def get_demo_scenario(scenario_id: str) -> Optional[DemoScenario]:
    for s in DEMO_SCENARIOS:
        if s.id == scenario_id:
            return s
    return None
