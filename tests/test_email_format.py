from email import policy
from email.charset import Charset
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

import pytest
from babel.messages.mofile import write_mo
from babel.messages.pofile import read_po
from flask import Flask
from flask_babel import force_locale

from swpt_login import emails
from swpt_login.config import Configuration
from swpt_login.extensions import babel, mail


EMAIL = "recipient@example.net"
LINK = "https://example.com/action?token=" + "a" * 1200 + "&next=%2F"
EMAIL_CASES = [
    (emails.send_duplicate_registration_email, (EMAIL,)),
    (emails.send_change_password_email, (EMAIL, LINK)),
    (emails.send_change_password_success_email, (EMAIL, LINK)),
    (emails.send_confirm_registration_email, (EMAIL, LINK)),
    (
        emails.send_verification_code_email,
        (EMAIL, "123456", "Браузър <test> & device", LINK),
    ),
    (emails.send_change_email_address_request_email, (EMAIL, LINK)),
    (emails.send_change_email_address_email, (EMAIL, LINK)),
    (emails.send_change_recovery_code_email, (EMAIL, LINK)),
    (emails.send_delete_account_email, (EMAIL, LINK, LINK)),
]


@pytest.fixture(scope="module")
def translations_directory(tmp_path_factory):
    # Exercise the actual Bulgarian translations without changing the source
    # tree or requiring precompiled catalogs from a Docker image.
    source = Path(emails.__file__).parent / "translations/bg/LC_MESSAGES/messages.po"
    directory = tmp_path_factory.mktemp("mail-translations")
    target = directory / "bg/LC_MESSAGES/messages.mo"
    target.parent.mkdir(parents=True)
    with source.open("rb") as po_file, target.open("wb") as mo_file:
        write_mo(mo_file, read_po(po_file, locale="bg"))
    return str(directory)


@pytest.fixture
def mail_app(translations_directory, sender):
    # Rendering and SMTP serialization do not require PostgreSQL or Redis.
    app = Flask("swpt_login")
    app.config.from_object(Configuration)
    app.config.update(
        TESTING=True,
        MAIL_DEFAULT_SENDER=sender,
        MAIL_SUPPRESS_SEND=False,
        MAIL_USE_SSL=False,
        MAIL_USE_TLS=False,
        MAIL_USERNAME=None,
        MAIL_PASSWORD=None,
        BABEL_TRANSLATION_DIRECTORIES=translations_directory,
    )
    mail.init_app(app)
    babel.init_app(app)
    return app


@pytest.mark.parametrize("language", ["en", "bg"])
@pytest.mark.parametrize(
    "sender",
    [
        "no-reply@example.com",
        "Swaptacular <no-reply@example.com>",
        ("Сговор", "no-reply@mail.example.org"),
    ],
)
@pytest.mark.parametrize(
    "send_email,args", EMAIL_CASES, ids=[case[0].__name__ for case in EMAIL_CASES]
)
def test_smtp_message_format(mocker, mail_app, language, sender, send_email, args):
    smtp = mocker.patch("flask_mail.smtplib.SMTP", autospec=True).return_value
    body_encoding_before = Charset("utf-8").body_encoding

    with mail_app.test_request_context(), force_locale(language):
        with mail.record_messages() as outbox:
            send_email(*args)

        assert len(outbox) == 1
        message = outbox[0]
        smtp.sendmail.assert_called_once()
        envelope_from, recipients, raw, mail_options, _ = smtp.sendmail.call_args.args
        parsed = BytesParser(policy=policy.default).parsebytes(raw)
        sender_address = (
            sender[1] if isinstance(sender, tuple) else parseaddr(sender)[1]
        )

        assert parseaddr(envelope_from)[1] == sender_address
        assert recipients == [EMAIL]
        assert parseaddr(str(parsed["From"]))[1] == sender_address
        assert str(parsed["To"]) == EMAIL
        assert str(parsed["Subject"]) == message.subject
        assert len(parsed.get_all("Message-ID")) == 1
        assert str(parsed["Message-ID"]).endswith(
            "@" + sender_address.rsplit("@", 1)[1] + ">"
        )
        assert message.msgId == str(parsed["Message-ID"])
        assert message.msgId in message.as_string()

        # Verify the bytes actually submitted to SMTP, not just Message fields.
        assert raw.isascii()
        assert b"\n" not in raw.replace(b"\r\n", b"")
        assert all(len(line) <= 998 for line in raw.split(b"\r\n"))
        assert "BODY=8BITMIME" not in mail_options
        parts = list(parsed.walk())
        assert all(not part.defects for part in parts)
        text_parts = [part for part in parts if not part.is_multipart()]
        assert [part.get_content_type() for part in text_parts] == [
            "text/plain",
            "text/html",
        ]
        for part, original in zip(text_parts, [message.body, message.html]):
            assert part["Content-Transfer-Encoding"] == "base64"
            assert part.get_content_charset() == "utf-8"
            assert part.get_payload(decode=True).decode("utf-8") == original

        assert message.html.startswith("<!DOCTYPE html>\n<html>")
        if language == "bg":
            assert not message.body.isascii()

        another_message = emails.Message(body="Another message")
        assert another_message.msgId != message.msgId
        assert Charset("utf-8").body_encoding == body_encoding_before
