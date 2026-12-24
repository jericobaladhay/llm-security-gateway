from llm_security_gateway.security.pii import redact


def test_redacts_email():
    result = redact("Email me at juan.delacruz@gmail.com please")
    assert result.text == "Email me at [EMAIL_1] please"
    assert result.findings == {"EMAIL": 1}


def test_redacts_ph_mobile_formats():
    text = "Call 09171234567 or +63 917 123 4567 or 0917-123-4567"
    result = redact(text)
    assert "917" not in result.text
    assert result.findings == {"PHONE": 3}


def test_redacts_government_ids():
    text = "TIN 123-456-789-000, SSS 34-1234567-8, PhilHealth 12-345678901-2"
    result = redact(text)
    assert result.text == "TIN [TIN_1], SSS [SSS_1], PhilHealth [PHILHEALTH_1]"


def test_same_value_gets_same_token():
    result = redact("a@b.com and a@b.com and c@d.com")
    assert result.text == "[EMAIL_1] and [EMAIL_1] and [EMAIL_2]"


def test_clean_text_is_unchanged():
    text = "What is the capital of the Philippines?"
    result = redact(text)
    assert result.text == text
    assert result.total == 0
