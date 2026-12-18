"""Optional local browser regression using Playwright with installed Chrome."""
import base64
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile

from playwright.sync_api import sync_playwright, expect
from check_checkpoints import services, FTO, PROXY, wait_for


def verify(browser, passwords, directory):
    errors = []

    def page(url):
        tab = browser.new_page()
        tab.on("pageerror", lambda error: errors.append(str(error)))
        tab.set_default_timeout(9500)
        tab.goto(url)
        return tab

    def login(code):
        tab = page(PROXY)
        tab.get_by_label("Employee email").fill("employee" + code + "@fto.example")
        tab.get_by_label("Password").fill(passwords["EMP-" + code])
        tab.get_by_role("button", name="Sign in").click()
        tab.get_by_role("button", name="Branch Comms").click()
        return tab

    fto = page(FTO + "/#branches")
    expect(fto.get_by_text("Verified", exact=True)).to_have_count(4)
    sales = login("0010")
    peer = login("0005")
    sales.get_by_label("Destination branch").select_option("stamford")
    peer.get_by_label("Destination branch").select_option("scranton")
    sales.get_by_placeholder("Write a secure message").fill("Review the updated schedule")
    sales.get_by_role("button", name="Encrypt & send").click()
    expect(peer.get_by_text("Review the updated schedule")).to_be_visible(timeout=10000)
    peer.get_by_text("Inspect Encrypted Envelope").click()
    expect(peer.get_by_text("ciphertext_b64", exact=False)).to_be_visible()
    with closing(sqlite3.connect(directory / "vault" / "vault.sqlite3")) as db, db:
        envelope = json.loads(db.execute("SELECT payload FROM envelopes").fetchone()[0])
        damaged = bytearray(base64.b64decode(envelope["ciphertext_b64"]))
        damaged[0] ^= 1
        envelope["ciphertext_b64"] = base64.b64encode(damaged).decode()
        db.execute("UPDATE envelopes SET payload=? WHERE nonce=?", (json.dumps(envelope), envelope["nonce"]))
    expect(peer.get_by_text("Integrity check failed. FTO notified.")).to_be_visible()
    wait_for(lambda state: any(e["event_type"] == "branch_message_tampered" for e in state["events"]))
    sales.get_by_role("button", name="Corporate Vault").click()
    sales.get_by_placeholder("Document title").fill("Board review")
    sales.get_by_label("Upload text or CSV").set_input_files(
        {"name": "board.txt", "mimeType": "text/plain", "buffer": b"Private board material"})
    sales.get_by_role("button", name="Encrypt & store").click()
    expect(sales.get_by_text("Document encrypted and stored.")).to_be_visible()
    with sales.expect_download() as download:
        sales.locator("article").filter(has_text="q4-enterprise-pipeline.csv").get_by_text("Download").click()
    rows = download.value.path().read_bytes().splitlines()
    del rows[1]
    wait_for(lambda state: any(e["metadata"].get("watermark_id") for e in state["events"]))
    admin = login("0003")
    admin.get_by_role("button", name="Admin & IAM Console").click()
    expect(admin.get_by_text("Vault Access Control")).to_be_visible()
    admin.get_by_label("Access for EMP-0006").select_option("read_only_users")
    expect(admin.get_by_label("Access for EMP-0006")).to_have_value("read_only_users")
    fto.get_by_role("link", name="Email Security").click()
    fto.get_by_role("button", name="Raw Email").click()
    fto.get_by_placeholder("Paste raw RFC email headers and body...").fill(
        "From: Finance <pay@example.test>\nTo: employee0010@fto.example\nSubject: Urgent account verification\n"
        "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\n\n"
        "Urgent! Verify your password immediately. Your account will be suspended. http://192.0.2.3/login")
    fto.get_by_role("button", name="Analyze Email").click()
    fto.get_by_role("button", name="Escalate to Investigation").click()
    for source in ("Email Security (CP2)", "Branch Comms (CP3)", "Corporate Vault (CP4)", "Auth & Data Transfers (CP1)"):
        expect(fto.get_by_text(source, exact=True).first).to_be_visible()
    fto.locator(".leak-checker input").set_input_files(
        {"name": "edited.csv", "mimeType": "text/csv", "buffer": b"\n".join(rows)})
    expect(fto.get_by_text("Watermark matched a specific download.")).to_be_visible()
    expect(fto.locator(".leak-checker")).to_contain_text("EMP-0010")
    fto.get_by_role("button", name="Open Investigation Case").click()
    expect(fto.locator(".leak-checker")).not_to_contain_text("Watermark matched")
    fto.get_by_role("link", name="Live Access Monitor").click()
    fto.get_by_role("button", name="Verify Audit Integrity").click()
    expect(fto.get_by_text("events intact")).to_be_visible()
    fto.get_by_role("link", name="Overview", exact=True).click()
    expect(fto.get_by_text("Phishing targets", exact=False)).to_be_visible()
    fto.get_by_text("Cross-checkpoint timeline", exact=False).click()
    expect(fto.get_by_text("Corporate Vault (CP4)", exact=True).first).to_be_visible()
    fto.get_by_role("link", name="Data Sources").click()
    expect(fto.locator(".dataset-counts")).to_be_visible(timeout=30000)
    fto.get_by_role("link", name="Review CSV investigations").click()
    expect(fto.get_by_label("25 incidents shown")).to_be_visible()
    assert not errors, errors
    print("PASS Chrome login, chat, inspector, tamper telemetry, vault, ACL, edited CSV, email escalation, "
          "four-source timeline, audit, overview, Data Sources and 25 archived incidents.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp, services(Path(temp)) as passwords, sync_playwright() as driver:
        browser = driver.chromium.launch(channel="chrome", headless=True)
        try:
            verify(browser, passwords, Path(temp))
        finally:
            browser.close()
