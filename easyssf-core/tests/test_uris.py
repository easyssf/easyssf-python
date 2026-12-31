"""SsfUrisTests of the Java library: a URL in a message, a log line or what shows the state of an
application has no query, no fragment and no user information."""

import json

import pytest

from easyssf.core import Setting, Settings, SettingsError
from easyssf.core.uris import for_message, has_user_information, reason_of


@pytest.mark.parametrize(
    "secret",
    [
        "https://transmitter.example/poll?token=s3cr3t",
        "https://transmitter.example/poll#s3cr3t",
        "https://user:s3cr3t@transmitter.example/poll",
        "https://s3cr3t@transmitter.example/poll?x=1#y",
        "https://not a url/?token=s3cr3t",
        "https://transmitter.example:port/poll?token=s3cr3t",
        "urn:s3cr3t",
        "/poll?token=s3cr3t",
        "poll?token=s3cr3t",
        "s3cr3t@host",
    ],
)
def test_url_in_a_message_has_no_query_fragment_or_user_information(secret: str):
    assert "s3cr3t" not in for_message(secret)


def test_url_in_a_message_keeps_scheme_host_port_and_path_and_says_what_is_left_out():
    assert for_message("https://transmitter.example:8443/tenants/a/poll") == (
        "https://transmitter.example:8443/tenants/a/poll"
    )
    assert for_message("https://transmitter.example") == "https://transmitter.example"
    assert for_message("https://transmitter.example/poll?token=x") == (
        "https://transmitter.example/poll (the rest of the URL is left out)"
    )
    assert for_message("http://[::1]:9000/poll?x=s3cr3t") == "http://[::1]:9000/poll (the rest of the URL is left out)"


def test_text_that_is_no_url_is_left_as_it_is():
    assert for_message("acme") == "acme" and for_message("") == ""
    assert for_message(None) == "None"
    assert for_message("/ssf/push") == "/ssf/push"


def test_url_with_user_information_is_told():
    # nothing of SSF logs in with a password in a URL
    for url in ("https://user@idp.example/", "https://user:s3cr3t@idp.example/poll", "https://:x@idp.example"):
        assert has_user_information(url), url
    for url in ("https://idp.example/poll?mail=a@b.example", "https://idp.example/@x", "idp.example", "", "https://["):
        assert not has_user_information(url), url


def test_exception_of_somebody_else_is_named_by_its_type_and_not_quoted():
    # the message of an HTTP client, a parser or a handler may quote a URL as it is
    try:
        raise OSError("could not reach https://idp.example/token?client_secret=s3cr3t")
    except OSError as error:
        assert reason_of(error) == "OSError"
    try:
        json.loads("{s3cr3t")
    except ValueError as error:
        assert reason_of(error) == "json.decoder.JSONDecodeError"
    assert reason_of(None) == "unknown"


def test_exception_of_easyssf_says_it_in_its_own_words_only_if_easyssf_made_it():
    # made by easyssf: the settings refuse a namespace
    with pytest.raises(SettingsError) as refused:
        Settings(event_families={"reason-demo": "no namespace"}).apply()
    assert reason_of(refused.value) == str(refused.value) != ""
    # an application can make an exception of easyssf with words of its own, in a store or a
    # token provider for instance; so is what an exception says that was never raised
    try:
        raise SettingsError(Setting.EVENT_ALIAS, "a", "b", "https://idp.example/poll?token=s3cr3t")
    except SettingsError as made_here:
        assert reason_of(made_here) == "easyssf.core.settings.SettingsError"
    never_raised = SettingsError(Setting.EVENT_ALIAS, "a", "b", "token=s3cr3t")
    assert reason_of(never_raised) == "easyssf.core.settings.SettingsError"
    # the exceptions of the database stores quote what the database said
    assert reason_of(_raised_in_easyssf()) == "easyssf.core.sql.operations.SqlError"


def _raised_in_easyssf() -> BaseException:
    from easyssf.core.sql import placeholders

    try:
        placeholders("SELECT ? FROM T", 0)
    except Exception as error:
        return error
    raise AssertionError("not refused")
