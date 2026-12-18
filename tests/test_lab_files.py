"""
Structural tests for the Home SOC Lab artefacts.

These tests don't need a live Wazuh manager — they verify the parts that can
be verified offline and that break silently if you get them wrong:

  * every XML file is well-formed (a malformed rules file stops the manager
    loading ANY local rules, with one log line as your only clue),
  * every custom rule has an id, a level, a description, a <mitre> mapping
    and a human-readable MITRE comment directly above it,
  * frequency rules reference helper rules that actually exist,
  * every rule ID the test-cases promise an alert for exists in the rules,
  * the Sysmon config contains the event coverage the rules depend on.

Run:  python -m pytest tests/ -v
"""

import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = ROOT / "rules" / "local_rules.xml"
DECODER_FILE = ROOT / "rules" / "local_decoder.xml"
SYSMON_FILE = ROOT / "deploy" / "sysmon-config.xml"
TESTCASES_DIR = ROOT / "test-cases"

MITRE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


def parse_with_comments(path: Path) -> ET.Element:
    """Parse XML keeping comments (needed to check the MITRE comment blocks).
    Files with several top-level elements (Wazuh decoder files) are wrapped
    in a synthetic root first. NOTE: an XMLParser instance is single-use, so
    each attempt gets a fresh one."""
    text = path.read_text(encoding="utf-8")
    try:
        parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
        return ET.fromstring(text, parser=parser)
    except ET.ParseError:
        wrapped = "<synthetic-root>\n" + text + "\n</synthetic-root>"
        parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
        return ET.fromstring(wrapped, parser=parser)


def get_rules():
    root = parse_with_comments(RULES_FILE)
    return root, root.findall(".//rule")


# --------------------------------------------------------------------------
# Well-formedness
# --------------------------------------------------------------------------

def test_rules_xml_well_formed():
    root = parse_with_comments(RULES_FILE)
    assert root.tag == "group"


def test_decoder_xml_well_formed():
    root = parse_with_comments(DECODER_FILE)
    decoders = root.findall(".//decoder")
    assert len(decoders) >= 1, "expected at least one decoder"


def test_sysmon_xml_well_formed():
    root = parse_with_comments(SYSMON_FILE)
    assert root.tag == "Sysmon"


# --------------------------------------------------------------------------
# Custom rules: required fields and MITRE mapping
# --------------------------------------------------------------------------

def test_every_rule_has_id_level_description():
    _, rules = get_rules()
    assert len(rules) >= 8, "expected at least 8 custom rules (detections + helpers)"
    for rule in rules:
        rid = rule.get("id")
        assert rid and rid.isdigit(), f"rule missing numeric id: {ET.tostring(rule)[:80]}"
        assert int(rid) >= 100000, f"rule {rid} is outside the local-rule ID range"
        level = rule.get("level")
        assert level is not None and level.isdigit(), f"rule {rid} missing level"
        assert 0 <= int(level) <= 15, f"rule {rid} level {level} outside Wazuh's 0-15 range"
        desc = rule.find("description")
        assert desc is not None and (desc.text or "").strip(), f"rule {rid} missing description"


def test_rule_ids_unique():
    _, rules = get_rules()
    ids = [r.get("id") for r in rules]
    assert len(ids) == len(set(ids)), "duplicate rule IDs"


def test_every_rule_has_mitre_block_and_comment():
    root, rules = get_rules()
    # Walk the group's children in order. Each rule is preceded by a comment
    # BLOCK made of several consecutive <!-- --> elements (separator lines
    # and text lines), so accumulate all comments since the previous rule.
    comment_for = {}
    pending = []
    for child in root:
        if child.tag is ET.Comment:
            pending.append(child.text or "")
        elif child.tag == "rule":
            comment_for[child.get("id")] = "\n".join(pending)
            pending = []
    for rule in rules:
        rid = rule.get("id")
        mitre = rule.find("mitre")
        assert mitre is not None, f"rule {rid} has no <mitre> block"
        ids = [i.text.strip() for i in mitre.findall("id") if i.text]
        assert ids, f"rule {rid} has an empty <mitre> block"
        for mid in ids:
            assert MITRE_ID.match(mid), f"rule {rid}: '{mid}' is not a valid ATT&CK technique ID"
        comment = comment_for.get(rid, "")
        assert "MITRE ATT&CK" in comment, f"rule {rid} has no MITRE comment block above it"
        # The comment should name the same technique the <mitre> block carries.
        assert any(mid in comment for mid in ids), (
            f"rule {rid}: comment does not mention its technique {ids}"
        )


def test_frequency_rules_reference_existing_helpers():
    _, rules = get_rules()
    ids = {r.get("id") for r in rules}
    for rule in rules:
        if rule.get("frequency"):
            assert rule.get("timeframe"), f"rule {rule.get('id')} has frequency but no timeframe"
            sid = rule.find("if_matched_sid")
            assert sid is not None and sid.text.strip() in ids, (
                f"rule {rule.get('id')} references unknown helper {sid.text if sid is not None else None}"
            )
            assert rule.find("same_field") is not None, (
                f"rule {rule.get('id')} is a frequency rule without <same_field> grouping"
            )


def test_decoder_has_regex_and_order():
    root = parse_with_comments(DECODER_FILE)
    for dec in root.findall(".//decoder"):
        assert dec.get("name"), "decoder without a name"
        if dec.find("parent") is None:  # root decoder must do the extraction
            assert dec.find("regex") is not None, f"decoder {dec.get('name')} missing <regex>"
            assert dec.find("order") is not None, f"decoder {dec.get('name')} missing <order>"


# --------------------------------------------------------------------------
# Cross-references: test cases ↔ rules ↔ Sysmon config
# --------------------------------------------------------------------------

def test_testcases_reference_existing_rules():
    _, rules = get_rules()
    ids = {r.get("id") for r in rules}
    referenced = set()
    for md in TESTCASES_DIR.glob("*.md"):
        referenced |= set(re.findall(r"\*\*(100\d{3})\*\*", md.read_text(encoding="utf-8")))
    assert referenced, "no rule IDs referenced from the test cases"
    missing = referenced - ids
    assert not missing, f"test cases promise alerts for rules that don't exist: {missing}"


def test_sysmon_config_covers_rule_telemetry():
    text = SYSMON_FILE.read_text(encoding="utf-8")
    # Rule 100100 needs ProcessAccess on lsass.exe; 100101/100102/100107 need
    # ProcessCreate; 100110's companion FileCreate coverage for EICAR.
    assert "ProcessAccess" in text and "lsass.exe" in text
    assert "ProcessCreate" in text
    assert "FileCreate" in text and "eicar.com" in text
    assert "NetworkConnect" in text and "DnsQuery" in text


def test_deploy_script_bash_syntax():
    script = ROOT / "deploy" / "install-wazuh-docker.sh"
    result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    assert result.returncode == 0, f"bash syntax error: {result.stderr}"
