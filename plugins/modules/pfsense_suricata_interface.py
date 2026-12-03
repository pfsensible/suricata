#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2020, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2019, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_suricata_interface
short_description: Manage pfSense Suricata interface entries
description:
  - Manages interface entries in the Suricata package configuration.
  - Omitted options preserve their existing settings.
version_added: "0.1.0"
author: Orion Poplawski (@opoplawski)
requirements:
  - The Suricata package must be installed on pfSense.
options:
  interface:
    description:
      - pfSense interface identifier, such as C(lan) or C(opt1).
      - Also accepts an assigned interface name, device name, or the unique description of an existing Suricata entry.
      - Names and descriptions are matched case-insensitively. Use the interface identifier to disambiguate matches.
    required: true
    type: str
  descr:
    description:
      - Description to store on the Suricata interface entry.
      - Omit this option to preserve the existing description, or pass an empty string to clear it.
    type: str
  uuid:
    description:
      - Numeric UUID for the Suricata interface entry.
      - With I(state=present), the module looks up this UUID if no entry matches I(interface).
      - Supply a UUID for new entries that need one. Omitting this option leaves the UUID of an existing entry as-is.
    type: int
  alertsystemlog:
    description:
      - "Send Alerts to System Log."
    type: "bool"
  alertsystemlog_facility:
    description:
      - "Log Facility."
    type: "str"
    choices: ["auth", "authpriv", "daemon", "kern", "security", "syslog", "user",
              "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"]
  alertsystemlog_priority:
    description:
      - "Log Priority."
    type: "str"
  app_layer_error_policy:
    description:
      - "Application Layer Parser Exception Policy."
    type: "str"
    choices: ["drop-flow", "pass-flow", "bypass", "drop-packet", "pass-packet", "reject", "ignore"]
  append_http_log:
    description:
      - "Append HTTP Log."
    type: "bool"
  append_stats_log:
    description:
      - "Append Stats Log."
    type: "bool"
  append_tls_log:
    description:
      - "Append TLS Log."
    type: "bool"
  asn1_max_frames:
    description:
      - "Asn1 Max Frames."
    type: "int"
  autoflowbitrules:
    description:
      - "Automatically include rules required by flowbit dependencies."
    type: "bool"
  autofp_scheduler:
    description:
      - "AutoFP Scheduler Type."
    type: "str"
    choices: ["hash", "ippair"]
  bittorrent_parser:
    description:
      - "BitTorrent-DHT Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  block_drops_only:
    description:
      - "Block On DROP Only."
    type: "bool"
  blockoffenders:
    description:
      - "Block Offenders."
    type: "bool"
  blockoffendersip:
    description:
      - "Which IP to Block."
    type: "str"
    choices: ["src", "dst", "both"]
  blockoffenderskill:
    description:
      - "Kill States."
    type: "bool"
  configpassthru:
    description:
      - "Additional Suricata YAML as plain text."
      - The contents are redacted in reported changes.
    type: "str"
  custom_vars:
    description:
      - "Custom Suricata server and port variables backed by pfSense aliases."
      - Replaces the configured list when supplied. Use an empty list to clear it.
    type: "list"
    elements: "dict"
    suboptions:
      name:
        description: "Name of the Suricata variable, without the dollar sign."
        type: str
        required: true
      type:
        description: "Whether the variable contains server addresses or ports."
        type: str
        required: true
        choices: ["server", "port"]
      value:
        description: "Name of the pfSense alias that provides the value."
        type: str
        required: true
  customrules:
    description:
      - "Local Suricata rules as plain text."
    type: "str"
  dcerpc_parser:
    description:
      - "DCERPC Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  def_dnp3_ports:
    description:
      - "Name of the pfSense alias that overrides C(DNP3_PORTS)."
    type: "str"
  def_aim_servers:
    description:
      - "Name of the pfSense alias that overrides C(AIM_SERVERS)."
    type: "str"
  def_dnp3_client:
    description:
      - "Name of the pfSense alias that overrides C(DNP3_CLIENT)."
    type: "str"
  def_dnp3_server:
    description:
      - "Name of the pfSense alias that overrides C(DNP3_SERVER)."
    type: "str"
  def_dns_servers:
    description:
      - "Name of the pfSense alias that overrides C(DNS_SERVERS)."
    type: "str"
  def_enip_client:
    description:
      - "Name of the pfSense alias that overrides C(ENIP_CLIENT)."
    type: "str"
  def_enip_server:
    description:
      - "Name of the pfSense alias that overrides C(ENIP_SERVER)."
    type: "str"
  def_file_data_ports:
    description:
      - "Name of the pfSense alias that overrides C(FILE_DATA_PORTS)."
    type: "str"
  def_ftp_ports:
    description:
      - "Name of the pfSense alias that overrides C(FTP_PORTS)."
    type: "str"
  def_ftp_servers:
    description:
      - "Name of the pfSense alias that overrides C(FTP_SERVERS)."
    type: "str"
  def_http_ports:
    description:
      - "Name of the pfSense alias that overrides C(HTTP_PORTS)."
    type: "str"
  def_http_servers:
    description:
      - "Name of the pfSense alias that overrides C(HTTP_SERVERS)."
    type: "str"
  def_modbus_client:
    description:
      - "Name of the pfSense alias that overrides C(MODBUS_CLIENT)."
    type: "str"
  def_modbus_server:
    description:
      - "Name of the pfSense alias that overrides C(MODBUS_SERVER)."
    type: "str"
  def_oracle_ports:
    description:
      - "Name of the pfSense alias that overrides C(ORACLE_PORTS)."
    type: "str"
  def_shellcode_ports:
    description:
      - "Name of the pfSense alias that overrides C(SHELLCODE_PORTS)."
    type: "str"
  def_sip_ports:
    description:
      - "Name of the pfSense alias that overrides C(SIP_PORTS)."
    type: "str"
  def_sip_servers:
    description:
      - "Name of the pfSense alias that overrides C(SIP_SERVERS)."
    type: "str"
  def_smtp_servers:
    description:
      - "Name of the pfSense alias that overrides C(SMTP_SERVERS)."
    type: "str"
  def_sql_servers:
    description:
      - "Name of the pfSense alias that overrides C(SQL_SERVERS)."
    type: "str"
  def_ssh_ports:
    description:
      - "Name of the pfSense alias that overrides C(SSH_PORTS)."
    type: "str"
  def_ssh_servers:
    description:
      - "Name of the pfSense alias that overrides C(SSH_SERVERS)."
    type: "str"
  def_telnet_servers:
    description:
      - "Name of the pfSense alias that overrides C(TELNET_SERVERS)."
    type: "str"
  defrag_memcap_policy:
    description:
      - "Defrag Memory Cap Exception Policy."
    type: "str"
    choices: ["bypass", "drop-packet", "pass-packet", "reject", "ignore"]
  delayed_detect:
    description:
      - "Delayed Detect."
    type: "bool"
  detect_eng_profile:
    description:
      - "Detect-Engine Profile."
    type: "str"
    choices: ["low", "medium", "high"]
  dhcp_parser:
    description:
      - "DHCP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  disable_sid_file:
    description:
      - "Name of the automatic SID management list used to disable rules."
    type: "str"
  dns_global_memcap:
    description:
      - "Global DNS parser memory cap in bytes."
    type: "int"
  dns_parser_tcp:
    description:
      - "TCP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  dns_parser_tcp_ports:
    description:
      - "TCP Detection Port."
    type: "str"
  dns_parser_udp:
    description:
      - "UDP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  dns_parser_udp_ports:
    description:
      - "UDP Detection Port."
    type: "str"
  dns_request_flood_limit:
    description:
      - "Request Flood Limit."
    type: "int"
  dns_state_memcap:
    description:
      - "Per-flow DNS parser memory cap in bytes."
    type: "int"
  drop_sid_file:
    description:
      - "Name of the automatic SID management list used to drop rules."
    type: "str"
  enable:
    description:
      - "Enable Suricata on the interface."
    type: "bool"
  enable_async_sessions:
    description:
      - "Enable Async Streams."
    type: "bool"
  enable_eve_log:
    description:
      - "Enable EVE JSON logging."
    type: "bool"
  enable_file_store:
    description:
      - "Enable File-Store."
    type: "bool"
  enable_http_log:
    description:
      - "Enable HTTP Log."
    type: "bool"
  enable_iprep:
    description:
      - "Enable IP reputation on the interface."
    type: "bool"
  enable_midstream_sessions:
    description:
      - "Enable Mid-Stream Sessions."
    type: "bool"
  enable_pcap_log:
    description:
      - "Enable Packet Log."
    type: "bool"
  enable_sid_file:
    description:
      - "Name of the automatic SID management list used to enable rules."
    type: "str"
  enable_stats_collection:
    description:
      - "Enable Stats Collection."
    type: "bool"
  enable_stats_log:
    description:
      - "Enable Stats Log."
    type: "bool"
  enable_telegraf_stats:
    description:
      - "Enable Telegraf Stats."
    type: "bool"
  enable_tls_log:
    description:
      - "Enable TLS Log."
    type: "bool"
  enable_tls_store:
    description:
      - "Enable TLS Store."
    type: "bool"
  enable_verbose_logging:
    description:
      - "Enable Verbose Logging."
    type: "bool"
  enip_parser:
    description:
      - "ENIP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  eve_log_alert_drops:
    description:
      - "Include alerts in EVE drop events."
    type: "bool"
  eve_log_alerts:
    description:
      - "Log alerts in EVE."
    type: "bool"
  eve_log_alerts_http:
    description:
      - "Include HTTP data in EVE alerts."
    type: "bool"
  eve_log_alerts_metadata:
    description:
      - "Include App Layer Metadata in EVE."
    type: "bool"
  eve_log_alerts_packet:
    description:
      - "Include the packet in EVE alerts."
    type: "bool"
  eve_log_alerts_payload:
    description:
      - "EVE Log Alert Payload Data Formats."
    type: "str"
    choices: ["off", "only-base64", "only-printable", "on"]
  eve_log_alerts_tagged:
    description:
      - "Include Tagged Packets in EVE."
    type: "bool"
  eve_log_alerts_verdict:
    description:
      - "Include Engine Verdict in EVE."
    type: "bool"
  eve_log_alerts_xff:
    description:
      - "Include EVE HTTP XFF Support in EVE."
    type: "bool"
  eve_log_alerts_xff_deployment:
    description:
      - "EVE X-Forwarded-For Deployment."
    type: "str"
    choices: ["reverse", "forward"]
  eve_log_alerts_xff_header:
    description:
      - "EVE Log Alert X-Forwarded-For Header."
    type: "str"
  eve_log_alerts_xff_mode:
    description:
      - "EVE X-Forwarded-For Operational Mode."
    type: "str"
    choices: ["extra-data", "overwrite"]
  eve_log_anomaly:
    description:
      - "Log anomalies in EVE."
    type: "bool"
  eve_log_anomaly_packethdr:
    description:
      - "Include Anomaly Packet Hdr in EVE."
    type: "bool"
  eve_log_anomaly_type_applayer:
    description:
      - "Include App Layer Anomaly in EVE."
    type: "bool"
  eve_log_anomaly_type_decode:
    description:
      - "Include Decode Anomaly in EVE."
    type: "bool"
  eve_log_anomaly_type_stream:
    description:
      - "Include Stream Anomaly in EVE."
    type: "bool"
  eve_log_bittorrent:
    description:
      - "Include BitTorrent in EVE."
    type: "bool"
  eve_log_dhcp:
    description:
      - "Include DHCP Messages in EVE."
    type: "bool"
  eve_log_dhcp_extended:
    description:
      - "Include Extended DHCP Info in EVE."
    type: "bool"
  eve_log_dns:
    description:
      - "Include DNS in EVE."
    type: "bool"
  eve_log_drop:
    description:
      - "Log dropped traffic to EVE on package versions that use this option."
    type: "bool"
  eve_log_drops:
    description:
      - "Log drops in EVE."
    type: "bool"
  eve_log_drops_flows:
    description:
      - "EVE Drop Log Flows."
    type: "str"
    choices: ["all", "start"]
  eve_log_drops_verdict:
    description:
      - "Include Engine Verdicts in EVE."
    type: "bool"
  eve_log_ethernet:
    description:
      - "Include Ethernet MAC addresses in EVE events."
    type: "bool"
  eve_log_files:
    description:
      - "Include Tracked Files in EVE."
    type: "bool"
  eve_log_files_hash:
    description:
      - "Tracked-Files Checksum."
    type: "str"
    choices: ["none", "md5", "sha1", "sha256"]
  eve_log_files_magic:
    description:
      - "Include Enable Logging Magic for Tracked-Files in EVE."
    type: "bool"
  eve_log_flow:
    description:
      - "Include Flows in EVE."
    type: "bool"
  eve_log_ftp:
    description:
      - "Include FTP in EVE."
    type: "bool"
  eve_log_http:
    description:
      - "Include HTTP in EVE."
    type: "bool"
  eve_log_http2:
    description:
      - "Include HTTP2 in EVE."
    type: "bool"
  eve_log_http_extended:
    description:
      - "Include Extended HTTP Info in EVE."
    type: "bool"
  eve_log_http_extended_headers:
    description:
      - "Extended HTTP Headers."
      - Use an empty list to clear the setting.
    type: "list"
    elements: "str"
  eve_log_ikev2:
    description:
      - "Include IKE in EVE."
    type: "bool"
  eve_log_krb5:
    description:
      - "Include Kerberos in EVE."
    type: "bool"
  eve_log_mqtt:
    description:
      - "Include MQTT in EVE."
    type: "bool"
  eve_log_netflow:
    description:
      - "Include Net Flows in EVE."
    type: "bool"
  eve_log_nfs:
    description:
      - "Include NFS in EVE."
    type: "bool"
  eve_log_pgsql:
    description:
      - "Include PostgreSQL in EVE."
    type: "bool"
  eve_log_quic:
    description:
      - "Include QUICv1 in EVE."
    type: "bool"
  eve_log_rdp:
    description:
      - "Include RDP in EVE."
    type: "bool"
  eve_log_rfb:
    description:
      - "Include RFB in EVE."
    type: "bool"
  eve_log_sip:
    description:
      - "Include SIP in EVE."
    type: "bool"
  eve_log_smb:
    description:
      - "Include SMB in EVE."
    type: "bool"
  eve_log_smtp:
    description:
      - "Include SMTP in EVE."
    type: "bool"
  eve_log_smtp_extended:
    description:
      - "Include Extended SMTP Info in EVE."
    type: "bool"
  eve_log_smtp_extended_fields:
    description:
      - "Extended SMTP Fields."
      - Use an empty list to clear the setting.
    type: "list"
    elements: "str"
  eve_log_snmp:
    description:
      - "Include SNMP in EVE."
    type: "bool"
  eve_log_ssh:
    description:
      - "Include SSH Handshakes in EVE."
    type: "bool"
  eve_log_stats:
    description:
      - "Include Perf Stats in EVE."
    type: "bool"
  eve_log_stats_deltas:
    description:
      - "Include Stats deltas in EVE."
    type: "bool"
  eve_log_stats_threads:
    description:
      - "Include Stats per thread in EVE."
    type: "bool"
  eve_log_stats_totals:
    description:
      - "Include Stats total in EVE."
    type: "bool"
  eve_log_tftp:
    description:
      - "Include TFTP in EVE."
    type: "bool"
  eve_log_tls:
    description:
      - "Include TLS Handshakes in EVE."
    type: "bool"
  eve_log_tls_extended:
    description:
      - "Include Extended TLS Info in EVE."
    type: "bool"
  eve_log_tls_extended_fields:
    description:
      - "Extended TLS Fields."
      - Use an empty list to clear the setting.
    type: "list"
    elements: "str"
  eve_output_socket:
    description:
      - "EVE Output Socket Name."
    type: "str"
  eve_output_type:
    description:
      - "EVE log destination. Use C(regular) for a file."
    type: "str"
    choices: ["regular", "syslog", "redis", "unix_dgram", "unix_stream"]
  eve_redis_key:
    description:
      - Name of the Redis key or channel that receives EVE events.
    type: "str"
  eve_redis_mode:
    description:
      - "EVE REDIS Mode."
    type: "str"
    choices: ["list", "rpush", "channel"]
  eve_redis_port:
    description:
      - "TCP port of the Redis server for EVE output."
    type: "int"
  eve_redis_server:
    description:
      - "Redis Server."
    type: "str"
  eve_systemlog_facility:
    description:
      - "EVE Syslog Output Facility."
    type: "str"
    choices: ["auth", "authpriv", "daemon", "kern", "security", "syslog", "user",
              "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"]
  eve_systemlog_priority:
    description:
      - "EVE Syslog Output Priority."
    type: "str"
  externallistname:
    description:
      - "Name of the list used for C(EXTERNAL_NET)."
    type: "str"
  file_store_logdir:
    description:
      - "File Store Logging Directory."
    type: "str"
  flow_emerg_recovery:
    description:
      - "Percentage of preallocated flows that must be available before leaving emergency mode."
    type: "int"
  flow_hash_size:
    description:
      - "Flow Hash Table Size."
    type: "int"
  flow_icmp_emerg_established_timeout:
    description:
      - "Timeout in seconds for established ICMP flows in emergency mode."
    type: "int"
  flow_icmp_emerg_new_timeout:
    description:
      - "Timeout in seconds for new ICMP flows in emergency mode."
    type: "int"
  flow_icmp_established_timeout:
    description:
      - "Timeout in seconds for established ICMP flows."
    type: "int"
  flow_icmp_new_timeout:
    description:
      - "Timeout in seconds for new ICMP flows."
    type: "int"
  flow_memcap:
    description:
      - "Flow Memory Cap in bytes."
    type: "int"
  flow_memcap_policy:
    description:
      - "Flow Memory Cap Exception Policy."
    type: "str"
    choices: ["bypass", "drop-packet", "pass-packet", "reject", "ignore"]
  flow_prealloc:
    description:
      - "Preallocated Flows."
    type: "int"
  flow_prune:
    description:
      - "Number of flows to prune when more flow entries are needed."
    type: "int"
  flow_tcp_closed_timeout:
    description:
      - "Timeout in seconds for closed TCP flows."
    type: "int"
  flow_tcp_emerg_closed_timeout:
    description:
      - "Timeout in seconds for closed TCP flows in emergency mode."
    type: "int"
  flow_tcp_emerg_established_timeout:
    description:
      - "Timeout in seconds for established TCP flows in emergency mode."
    type: "int"
  flow_tcp_emerg_new_timeout:
    description:
      - "Timeout in seconds for new TCP flows in emergency mode."
    type: "int"
  flow_tcp_established_timeout:
    description:
      - "Timeout in seconds for established TCP flows."
    type: "int"
  flow_tcp_new_timeout:
    description:
      - "Timeout in seconds for new TCP flows."
    type: "int"
  flow_udp_emerg_established_timeout:
    description:
      - "Timeout in seconds for established UDP flows in emergency mode."
    type: "int"
  flow_udp_emerg_new_timeout:
    description:
      - "Timeout in seconds for new UDP flows in emergency mode."
    type: "int"
  flow_udp_established_timeout:
    description:
      - "Timeout in seconds for established UDP flows."
    type: "int"
  flow_udp_new_timeout:
    description:
      - "Timeout in seconds for new UDP flows."
    type: "int"
  frag_hash_size:
    description:
      - "Fragmentation Hash Table Size."
    type: "int"
  frag_memcap:
    description:
      - "Defrag Memory Cap in bytes."
    type: "int"
  ftp_data_parser:
    description:
      - "FTP DATA parser."
    type: "bool"
  ftp_parser:
    description:
      - "FTP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  homelistname:
    description:
      - "Name of the list used for C(HOME_NET)."
    type: "str"
  host_hash_size:
    description:
      - "Host Hash Size."
    type: "int"
  host_memcap:
    description:
      - "Host table memory cap in bytes."
    type: "int"
  host_os_policy:
    description:
      - "Host operating system policies in evaluation order."
      - Replaces the configured list when supplied. Use an empty list to clear it.
    type: "list"
    elements: "dict"
    suboptions:
      name:
        description: "Name of the host OS policy."
        type: str
        required: true
      bind_to:
        description: "Name of the address alias to match. Use C(all) for the default policy."
        type: str
        required: true
      policy:
        description: "Suricata operating system policy, such as C(bsd)."
        type: str
        required: true
  host_prealloc:
    description:
      - "Host Preallocations."
    type: "int"
  http2_parser:
    description:
      - "HTTP2 Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  http_log_extended:
    description:
      - "Log Extended HTTP Info."
    type: "bool"
  http_log_filetype:
    description:
      - "HTTP Log File Type."
    type: "str"
    choices: ["regular", "unix_dgram", "unix_stream"]
  http_log_socket:
    description:
      - "HTTP Log Socket Name."
    type: "str"
  http_parser:
    description:
      - "HTTP application-layer parser mode."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  http_parser_memcap:
    description:
      - "HTTP parser memory cap in bytes."
    type: "int"
  ikev2_parser:
    description:
      - "IKE Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  imap_parser:
    description:
      - "IMAP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  inspect_recursion_limit:
    description:
      - "Inspection Recursion Limit."
    type: "int"
  intf_promisc_mode:
    description:
      - "Promiscuous Mode."
    type: "bool"
  intf_snaplen:
    description:
      - "Interface PCAP Snaplen in bytes."
    type: "int"
  ip_frag_timeout:
    description:
      - "IP fragment timeout in seconds."
    type: "int"
  ip_max_frags:
    description:
      - "Max Fragments."
    type: "int"
  ip_max_trackers:
    description:
      - "Max Trackers."
    type: "int"
  iplist_files:
    description:
      - "Names of the IP reputation data files available on pfSense."
      - Replaces the configured list when supplied. Use an empty list to clear it.
    type: "list"
    elements: "str"
  iprep_catlist:
    description:
      - "Name of the IP reputation categories file available on pfSense."
    type: "str"
  ips_mode:
    description:
      - "IPS Mode."
    type: "str"
    choices: ["ips_mode_legacy", "ips_mode_inline"]
  ips_netmap_threads:
    description:
      - "Number of Netmap threads, or C(auto)."
    type: "str"
  ips_policy:
    description:
      - "Name of the vendor IPS policy to apply."
    type: "str"
    choices: ["connectivity", "balanced", "security", "max-detect"]
  ips_policy_enable:
    description:
      - "Enable the vendor IPS policy."
    type: "bool"
  ips_policy_mode:
    description:
      - "IPS Policy Mode."
    type: "str"
    choices: ["alert", "policy"]
  krb5_parser:
    description:
      - "Kerberos Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  libhtp_policy:
    description:
      - "LibHTP policies for HTTP parsing."
      - Replaces the configured list when supplied. Use an empty list to clear it.
    type: "list"
    elements: "dict"
    suboptions:
      name:
        description: "Name of the HTTP policy."
        type: str
        required: true
      bind_to:
        description: "Name of the address alias to match. Use C(all) for the default policy."
        type: str
        required: true
      personality:
        description: "HTTP server behavior to emulate, such as C(IDS)."
        type: str
        required: true
      request_body_limit:
        description: "Maximum HTTP request body bytes to inspect."
        type: int
        required: true
      response_body_limit:
        description: "Maximum HTTP response body bytes to inspect."
        type: int
        required: true
      meta_field_limit:
        description: "Maximum bytes for HTTP request and response metadata."
        type: int
        required: true
      double_decode_path:
        description: "Decode the URI path twice."
        type: bool
        required: true
      double_decode_query:
        description: "Decode the URI query twice."
        type: bool
        required: true
      uri_include_all:
        description: "Include every URI component in the normalized URI."
        type: bool
        required: true
  max_pcap_log_files:
    description:
      - "Maximum number of packet capture log files to keep."
    type: "int"
  max_pcap_log_size:
    description:
      - "Maximum size of each packet capture log file in megabytes."
    type: "int"
  max_pending_packets:
    description:
      - "Max Pending Packets."
    type: "int"
  max_synack_queued:
    description:
      - "Max different SYN/ACKs to queue."
    type: "int"
  midstream_policy:
    description:
      - "Midstream Exception Policy."
    type: "str"
    choices: ["drop-flow", "pass-flow", "bypass", "drop-packet", "pass-packet", "reject", "ignore"]
  modify_sid_file:
    description:
      - "Name of the automatic SID management list used to modify rules."
    type: "str"
  mpm_algo:
    description:
      - "Multi-Pattern Matcher Algorithm."
    type: "str"
    choices: ["auto", "ac", "ac-bs", "ac-ks", "hs"]
  mqtt_parser:
    description:
      - "MQTT Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  msn_parser:
    description:
      - "MSN Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  nfs_parser:
    description:
      - "NFS Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  ntp_parser:
    description:
      - "NTP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  passlist_debug_log:
    description:
      - "Enable Passlist Debugging Log."
    type: "bool"
  passlistname:
    description:
      - "Name of the pass list to assign to the interface."
    type: "str"
  pcap_honor_pass_rules:
    description:
      - "Honor PASS Rules."
    type: "bool"
  pcap_log_conditional:
    description:
      - "Packet Log Conditional."
    type: "str"
    choices: ["alerts", "all", "tag"]
  pcap_use_stream_depth:
    description:
      - "Use Stream Depth."
    type: "bool"
  pgsql_parser:
    description:
      - "PostgreSQL Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  quic_parser:
    description:
      - "QUICv1 Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  rdp_parser:
    description:
      - "RDP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  reassembly_depth:
    description:
      - "Reassembly Depth in bytes."
    type: "int"
  reassembly_memcap:
    description:
      - "TCP stream reassembly memory cap in bytes."
    type: "int"
  reassembly_memcap_policy:
    description:
      - "Reassembly Memcap Exception Policy."
    type: "str"
    choices: ["drop-flow", "pass-flow", "bypass", "drop-packet", "pass-packet", "reject", "ignore"]
  reassembly_to_client_chunk:
    description:
      - "To-Client Chunk Size in bytes."
    type: "int"
  reassembly_to_server_chunk:
    description:
      - "To-Server Chunk Size in bytes."
    type: "int"
  reject_sid_file:
    description:
      - "Name of the automatic SID management list used to reject rules."
    type: "str"
  rfb_parser:
    description:
      - "RFB Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  rule_sid_force_alert:
    description:
      - "Rules with action forced to C(alert), specified as C(GID:SID) pairs."
      - Also accepts a C(||)-delimited string from an existing pfSense configuration. Use an empty list to clear the setting.
    type: "list"
    elements: "str"
  rule_sid_force_drop:
    description:
      - "Rules with action forced to C(drop), specified as C(GID:SID) pairs."
      - Also accepts a C(||)-delimited string from an existing pfSense configuration. Use an empty list to clear the setting.
    type: "list"
    elements: "str"
  rule_sid_force_reject:
    description:
      - "Rules with action forced to C(reject), specified as C(GID:SID) pairs."
      - Also accepts a C(||)-delimited string from an existing pfSense configuration. Use an empty list to clear the setting.
    type: "list"
    elements: "str"
  rule_sid_off:
    description:
      - "Rules to disable explicitly, specified as C(GID:SID) pairs."
      - Also accepts a C(||)-delimited string from an existing pfSense configuration. Use an empty list to clear the setting.
    type: "list"
    elements: "str"
  rule_sid_on:
    description:
      - "Rules to enable explicitly, specified as C(GID:SID) pairs."
      - Also accepts a C(||)-delimited string from an existing pfSense configuration. Use an empty list to clear the setting.
    type: "list"
    elements: "str"
  rulesets:
    description:
      - "Rule category filenames to load for the interface."
      - Also accepts a C(||)-delimited string from an existing pfSense configuration. Use an empty list to clear the setting.
    type: "list"
    elements: "str"
  runmode:
    description:
      - "Run Mode."
    type: "str"
    choices: ["autofp", "workers", "single"]
  sgh_mpm_context:
    description:
      - "Signature Group Header MPM Context."
    type: "str"
    choices: ["auto", "full", "single"]
  sid_state_order:
    description:
      - "Order in which automatic SID enable and disable lists are applied."
    type: "str"
    choices: ["disable_enable", "enable_disable"]
  sip_parser:
    description:
      - "SIP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  smb_parser:
    description:
      - "SMB Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  smtp_parser:
    description:
      - "SMTP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  smtp_parser_compute_body_md5:
    description:
      - "Compute MD5 hashes of SMTP MIME bodies."
    type: "bool"
  smtp_parser_decode_base64:
    description:
      - "Base64 MIME Decoding."
    type: "bool"
  smtp_parser_decode_mime:
    description:
      - "Enable MIME Decoding."
    type: "bool"
  smtp_parser_decode_quoted_printable:
    description:
      - "Quoted-Printable MIME Decoding."
    type: "bool"
  smtp_parser_extract_urls:
    description:
      - "MIME URL Extraction."
    type: "bool"
  snmp_parser:
    description:
      - "SNMP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  spm_algo:
    description:
      - "Single-Pattern Matcher Algorithm."
    type: "str"
    choices: ["auto", "bm", "hs"]
  ssh_parser:
    description:
      - "SSH Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  stats_upd_interval:
    description:
      - "Statistics update interval in seconds."
    type: "int"
  stream_bypass:
    description:
      - "Bypass Packets."
    type: "bool"
  stream_checksum_validation:
    description:
      - "Checksum Validation."
    type: "bool"
  stream_drop_invalid:
    description:
      - "Drop Invalid Packets."
    type: "bool"
  stream_memcap:
    description:
      - "Stream Memory Cap in bytes."
    type: "int"
  stream_memcap_policy:
    description:
      - "Memcap Exception Policy."
    type: "str"
    choices: ["drop-flow", "pass-flow", "bypass", "drop-packet", "pass-packet", "reject", "ignore"]
  stream_prealloc_sessions:
    description:
      - "Preallocated Sessions."
    type: "int"
  suppresslistname:
    description:
      - "Name of the suppression list to assign. Use an empty string to clear the assignment."
    type: "str"
  suricata_telegraf_unix_socket_name:
    description:
      - "Telegraf Unix Socket."
    type: "str"
  telnet_parser:
    description:
      - "Telnet Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  tftp_parser:
    description:
      - "TFTP Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  tls_detect_ports:
    description:
      - "Detection Ports."
    type: "str"
  tls_encrypt_handling:
    description:
      - "Encryption Handling."
    type: "str"
    choices: ["default", "bypass", "full"]
  tls_ja3_fingerprint:
    description:
      - "JA3/JA3S Fingerprint."
    type: "bool"
  tls_log_extended:
    description:
      - "Log Extended TLS Info."
    type: "bool"
  tls_log_filetype:
    description:
      - "TLS Log File Type."
    type: "str"
    choices: ["regular", "unix_dgram", "unix_stream"]
  tls_log_socket:
    description:
      - "TLS Log Socket Name."
    type: "str"
  tls_parser:
    description:
      - "TLS Parser."
    type: "str"
    choices: ["yes", "no", "detection-only"]
  tls_session_resumption:
    description:
      - "Enable TLS Session Resumption."
    type: "bool"
  state:
    description: Whether the Suricata interface entry should be present or absent.
    choices: ["present", "absent"]
    default: present
    type: str
  start:
    description:
      - Start Suricata on this interface if its process is stopped, including when the saved configuration is already up to date.
      - Requires I(state=present) and an enabled Suricata interface. Set I(enable=true) to enable it in the same task.
      - A running process is left running. The module waits up to 60 seconds for a newly launched process.
    default: false
    type: bool
"""

EXAMPLES = r"""
- name: Update the description of an existing LAN entry
  pfsensible.suricata.pfsense_suricata_interface:
    interface: lan
    descr: Office LAN

- name: Move an existing Suricata entry to an unused OPT1 interface
  pfsensible.suricata.pfsense_suricata_interface:
    interface: opt1
    uuid: 12345  # Replace with the UUID of the existing entry.

- name: Configure logging and rule categories on LAN
  pfsensible.suricata.pfsense_suricata_interface:
    interface: lan
    enable_http_log: false
    enable_eve_log: true
    alertsystemlog: true
    eve_output_type: syslog
    eve_systemlog_priority: notice
    rulesets:
      - emerging-dns.rules
      - emerging-web_client.rules
    rule_sid_off:
      - "1:2000001"
    suppresslistname: lan_suppression

- name: Enable and start Suricata on LAN
  pfsensible.suricata.pfsense_suricata_interface:
    interface: lan
    enable: true
    start: true
"""

RETURN = r"""
commands:
    description: the set of commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: always
    type: list
    sample: ["create suricata_interface 'lan'"]
interface:
    description: The pfSense identifier of the Suricata interface.
    returned: when state is present
    type: str
    sample: lan
interface_dev:
    description: The device name of the assigned interface, or null when the interface is unassigned.
    returned: when state is present
    type: str
    sample: ix1
uuid:
    description: The UUID of the Suricata interface.
    returned: when state is present
    type: str
    sample: "39530"
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.suricata.plugins.module_utils.suricata_interface import PFSenseSuricataInterfaceModule, SURICATA_INTERFACE_ARGUMENT_SPEC


def main():
    module = AnsibleModule(argument_spec=SURICATA_INTERFACE_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSenseSuricataInterfaceModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
