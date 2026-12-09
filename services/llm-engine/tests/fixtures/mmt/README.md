# MMT report fixtures (synthetic/public)

The JSON-lines fixtures were produced with the public
`ghcr.io/montimage-projects/mmt-image:latest` image from tiny synthetic PCAPs:

- `mmt-event-session-sample.jsonl`: report id 1000 event reports (`ip-event`) and id 100 session reports.
- `mmt-security-synscan-sample.jsonl`: report id 10 security alert for mmt-security rule 40 (TCP SYN scan) plus session reports.

`mmt-native-probe-sample.csv` is a four-line sample copied from mmt-operator
v1.7.8 output for a public PCAP: one id 1 startup/version row, one id 10 security row and two id 100 session
rows in the probe's default CSV output format.

The JSON fixtures contain only synthetic addresses and payloads; the CSV sample
comes from public capture data. `output.format=JSON` in mmt-probe writes one
JSON array per line; the security alert object is the ninth element of report
id 10. In CSV mode that object is the ninth comma-prefixed field and remains a
JSON object rather than CSV columns.
