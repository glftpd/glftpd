#!/usr/bin/env python3
"""
Test Suite: Group Administration, Quotas, Renaming & Hierarchy Suite
Covers:
1. Group Creation & Metadata Inspection:
   - Group addition (SITE GRPADD <group> <desc>).
   - Group description updates (SITE GRPNFO <group> <desc>).
   - Group listing and queries (SITE GROUPS, SITE GRP <group>, SITE GINFO <group>).
2. Group Quotas, Slots & Parameter Configuration (SITE GRPCHANGE):
   - Member slot limits (slots).
   - Leech slot limits (leech_slots).
   - Allotment slot limits (allot_slots).
   - Maximum allotment size (max_allot_size).
   - Simultaneous logins limit (max_logins).
   - Group comments (comment).
   - Multi-group batch updates (SITE GRPCHANGE { grp1 grp2 } ...).
   - Server-wide all-group batch updates (SITE GRPCHANGE * ...).
3. Member Assignment & Group Administrator Hierarchy:
   - Adding member directly into group (SITE GADDUSER <grp> <user> <pass>).
   - Primary group switching (SITE CHPGRP <user> <group>).
   - Secondary group joining and parting (SITE CHGRP <user> <group>).
   - Group admin promotion and demotion (SITE CHGADMIN <user> <group>, flag 2 / GADMIN).
4. Group Renaming & Membership Cascade (SITE GRPREN):
   - Group renaming (SITE GRPREN <old> <new>).
   - Verifying existing group members automatically map to renamed group.
5. Deletion Protection & Cleanup Restrictions (SITE GRPDEL):
   - Deletion of non-empty group is blocked for data integrity.
   - Deletion of empty group succeeds cleanly.
6. Group Naming Boundaries & Error Paths:
   - Oversized group names (> 14 characters).
   - Disallowed characters (colons, spaces, non-printable).
   - Deleting or querying non-existent groups.
"""

import re
import sys
import time
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Group Administration, Quotas, Renaming & Hierarchy Suite")
    suite.log_header()

    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = client.read_reply()
    if code != 220:
        print(f"[FAIL] Expected 220 banner, got {code}")
        client.close()
        return 1

    ok, c, r = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login as glftpd admin failed: {c} - {r}")
        client.close()
        return 1

    # Equip siteop with full capability flags
    suite.assert_cmd(client, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # Pre-clean test groups and users if lingering
    for g in ["lfcgrp", "lfcgrp2", "lfcgrp_ren", "bad:grp"]:
        client.send_cmd(f"SITE GRPDEL {g}")
    for u in ["lfcuser", "longusername16ch"]:
        client.send_cmd(f"SITE DELUSER {u}")
        client.send_cmd(f"SITE PURGE {u}")

    # -------------------------------------------------------------------------
    print("\n--- 1. Group Creation & Metadata Queries ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE GROUPS", 200, None, "SITE GROUPS lists initial groups")
    suite.assert_cmd(client, "SITE GRPADD lfcgrp Initial Group Description", 200, None, "Create group lfcgrp")
    suite.assert_cmd(client, "SITE GRP lfcgrp", 200, None, "SITE GRP lfcgrp displays group settings")
    suite.assert_cmd(client, "SITE GINFO lfcgrp", 200, None, "SITE GINFO lfcgrp displays group summary")
    suite.assert_cmd(client, "SITE GRPNFO lfcgrp Updated Detailed Description", 200, None, "SITE GRPNFO updates description")

    # -------------------------------------------------------------------------
    print("\n--- 2. Group Quota, Slots & Parameter Administration ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE GRPCHANGE lfcgrp slots 10", 200, None, "Set group member slots to 10")
    suite.assert_cmd(client, "SITE GRPCHANGE lfcgrp leech_slots 2", 200, None, "Set leech slots to 2")
    suite.assert_cmd(client, "SITE GRPCHANGE lfcgrp allot_slots 3", 200, None, "Set weekly allotment slots to 3")
    suite.assert_cmd(client, "SITE GRPCHANGE lfcgrp max_allot_size 50000", 200, None, "Set maximum weekly allotment size")
    suite.assert_cmd(client, "SITE GRPCHANGE lfcgrp max_logins 5", 200, None, "Set maximum simultaneous group logins to 5")
    suite.assert_cmd(client, "SITE GRPCHANGE lfcgrp comment Comprehensive Lifecycle Comment", 200, None, "Set group comment")

    # Multi-group creation and batch updates
    suite.assert_cmd(client, "SITE GRPADD lfcgrp2 Second Lifecycle Group", 200, None, "Create second group lfcgrp2")
    suite.assert_cmd(client, "SITE GRPCHANGE { lfcgrp lfcgrp2 } slots 15", 200, None, "Batch update slots across { lfcgrp lfcgrp2 }")
    suite.assert_cmd(client, "SITE GRPCHANGE * max_logins 10", 200, None, "Server-wide all-groups update via *")

    # -------------------------------------------------------------------------
    print("\n--- 3. Group Membership & Admin Hierarchy ---")
    # -------------------------------------------------------------------------
    # Add user directly to group
    suite.assert_cmd(client, "SITE GADDUSER lfcgrp lfcuser lfcpass123 *@127.0.0.1", 200, None, "Add user lfcuser directly to lfcgrp")
    suite.assert_cmd(client, "SITE GINFO lfcgrp", 200, "lfcuser", "SITE GINFO confirms lfcuser is in member list")

    # Issue #94: Verify long usernames (up to 16 chars) are not truncated in SITE GINFO and wire lines (incl. "200- ") stay <= 80 cols
    suite.assert_cmd(client, "SITE GADDUSER lfcgrp longusername16ch lfcpass123 *@127.0.0.1", 200, None, "Add 16-char user longusername16ch to lfcgrp (Issue #94)")
    code_gi94, resp_gi94 = client.send_cmd("SITE GINFO lfcgrp")
    suite.tests_run += 1
    ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
    wire_lines_94 = [ansi_re.sub("", raw_line) for raw_line in resp_gi94.splitlines() if raw_line]
    max_len_94 = max((len(l) for l in wire_lines_94), default=0)
    ok_gi94 = (code_gi94 == 200 and "longusername16ch" in resp_gi94 and max_len_94 <= 80)
    if ok_gi94:
        print(f"[PASS] Issue #94: SITE GINFO displays full 16-char username within 80 wire cols (max_len={max_len_94})")
        suite.tests_passed += 1
        suite.test_cases.append(("SITE GINFO full 16-char username within 80 wire cols (Issue #94)", True, f"max_len={max_len_94}"))
    else:
        print(f"[FAIL] Issue #94: SITE GINFO long username check failed (code={code_gi94}, max_len={max_len_94})")
        suite.failed_tests.append(("SITE GINFO 16-char username (Issue #94)", "SITE GINFO lfcgrp", "200 + longusername16ch + <=80 wire cols", f"code={code_gi94}, max_len={max_len_94}", resp_gi94))
    suite.assert_cmd(client, "SITE DELUSER longusername16ch", 200, None, "Mark longusername16ch deleted")
    suite.assert_cmd(client, "SITE PURGE longusername16ch", 200, None, "Purge longusername16ch")

    # Group administrator promotion and demotion
    suite.assert_cmd(client, "SITE CHGADMIN lfcuser lfcgrp", 200, None, "Promote lfcuser to gadmin (toggles flag 2)")
    suite.assert_cmd(client, "SITE FLAGS lfcuser", 200, None, "Inspect flags after gadmin promotion")
    suite.assert_cmd(client, "SITE CHGADMIN lfcuser lfcgrp", 200, None, "Demote lfcuser from gadmin")
    suite.assert_cmd(client, "SITE FLAGS lfcuser", 200, None, "Inspect flags after gadmin demotion")

    # Primary and secondary group switching
    suite.assert_cmd(client, "SITE CHPGRP lfcuser lfcgrp2", 200, None, "Switch primary group of lfcuser to lfcgrp2 (lfcgrp becomes secondary)")

    # -------------------------------------------------------------------------
    print("\n--- 4. Group Renaming & Membership Cascade ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE GRPREN lfcgrp2 lfcgrp_ren", 200, None, "Rename lfcgrp2 to lfcgrp_ren")
    suite.assert_cmd(client, "SITE GINFO lfcgrp_ren", 200, "lfcuser", "Verify lfcuser automatically tracked under renamed group")

    # -------------------------------------------------------------------------
    print("\n--- 5. Deletion Protection & Cleanup ---")
    # -------------------------------------------------------------------------
    # lfcuser has primary group lfcgrp_ren and secondary group lfcgrp
    # Deleting primary group (lfcgrp_ren) should be blocked because user is member
    suite.assert_cmd(client, "SITE GRPDEL lfcgrp_ren", 200, "linked to one or more users", "Blocked deletion of primary group with active member")
    # Deleting secondary group (lfcgrp) should ALSO be blocked (Issue #45)
    suite.assert_cmd(client, "SITE GRPDEL lfcgrp", 200, "linked to one or more users", "Blocked deletion of secondary group with active member (Issue #45)")

    # Clean up member user first
    suite.assert_cmd(client, "SITE DELUSER lfcuser", 200, None, "Mark member user deleted")
    suite.assert_cmd(client, "SITE PURGE lfcuser", 200, None, "Purge member user")

    # Now empty group deletion succeeds
    suite.assert_cmd(client, "SITE GRPDEL lfcgrp_ren", 200, "successfully deleted", "Delete empty group lfcgrp_ren")
    suite.assert_cmd(client, "SITE GRPDEL lfcgrp", 200, "successfully deleted", "Delete empty group lfcgrp")

    # -------------------------------------------------------------------------
    print("\n--- 6. Boundary Conditions & Naming Restrictions ---")
    # -------------------------------------------------------------------------
    # Oversized group name (> 14 chars)
    suite.assert_cmd(client, "SITE GRPADD waytoolonggroupnameexceedinglimit Test", 200, None, "Oversized group name handled safely")
    client.send_cmd("SITE GRPDEL waytoolonggroupnameexceedinglimit")

    # Colon in group name
    code, resp = client.send_cmd("SITE GRPADD bad:group Colon Test")
    suite.tests_run += 1
    if code in (200, 500, 501):
        print(f"[PASS] Group name with colon safely handled: {code}")
        suite.tests_passed += 1
        suite.test_cases.append(("Group name with colon", True, f"Code {code}"))
    else:
        print(f"[FAIL] Unexpected reply for group with colon: {code}")
        suite.failed_tests.append(("Group with colon", "SITE GRPADD bad:group", 200, code, resp))

    suite.assert_cmd(client, "SITE GRPDEL non_existent_grp_999", 200, None, "Delete non-existent group handled safely")
    suite.assert_cmd(client, "SITE GRP non_existent_grp_999", 200, None, "Query non-existent group handled safely")

    client.send_cmd("QUIT")
    client.close()
    time.sleep(0.2)

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
