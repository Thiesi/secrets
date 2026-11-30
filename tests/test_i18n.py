"""Every UI text has a German translation, and German pages render."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "tools"))
import i18n_check  # noqa: E402


def test_german_catalogue_is_complete():
    assert i18n_check.main() == 0


def test_german_pages(client):
    client.cookies.set("lang", "de")
    assert "Sicheres Geheimnis erzeugen" in client.get("/").text
    assert "So funktioniert's" in client.get("/how").text
    assert "Geheimnis anzeigen" in client.get("/s/AAAAAAAAAAAAAAAAAAAAAA").text


def test_accept_language(client):
    assert "Anmelden" in client.get("/login", headers={"Accept-Language": "de-DE,de;q=0.9"}).text
