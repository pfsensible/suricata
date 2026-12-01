#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2020, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2019, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_suricata_suppress
short_description: Manage pfSense Suricata suppression lists
description:
  - Manages named alert suppression lists in the Suricata package configuration.
version_added: "0.1.0"
author: Orion Poplawski (@opoplawski)
requirements:
  - The Suricata package must be installed on pfSense.
options:
  name:
    description:
      - Name used to identify the suppression list.
      - Supports ASCII letters, digits, and underscores.
    required: true
    type: str
  descr:
    description:
      - Description to store on the suppression list.
      - Omit this option to preserve the existing description, or pass an empty string to clear it.
    type: str
  rules:
    description:
      - Full contents of the suppression list, with one rule per line.
      - Line endings are normalized to CRLF before the rules are stored.
      - Omit this option to preserve the existing rules, or pass an empty string to clear them.
    type: str
  state:
    description: Whether the suppression list should be present or absent.
    choices: ["present", "absent"]
    default: present
    type: str
"""

EXAMPLES = r"""
- name: Create a suppression list for a local test signature
  pfsensible.suricata.pfsense_suricata_suppress:
    name: lab_suppressions
    descr: Lab signature exceptions
    rules: |-
      # Suppress the local test signature for this lab host.
      suppress gen_id 1, sig_id 1000001, track by_src, ip 192.0.2.10

- name: Remove an obsolete suppression list
  pfsensible.suricata.pfsense_suricata_suppress:
    name: obsolete_suppressions
    state: absent
"""

RETURN = r"""
commands:
    description: the set of commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: always
    type: list
    sample: ["create suricata_suppress 'lansuppress_57d8285cbd9c0', rules='suppress gen_id 1, sig_id 2210016'"]
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.suricata.plugins.module_utils.suricata_suppress import PFSenseSuricataSuppressModule, SURICATA_SUPPRESS_ARGUMENT_SPEC


def main():
    module = AnsibleModule(argument_spec=SURICATA_SUPPRESS_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSenseSuricataSuppressModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
