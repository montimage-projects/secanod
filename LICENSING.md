# Licensing

This repository's own content is licensed under the Apache License 2.0 (see
[LICENSE](LICENSE)). Copyright 2026 Montimage. Each component built into the
images keeps the license its owner declares, as listed below. Questions:
developer@montimage.eu.

## Components

| Component | In repo / in image | Owner | License | Declared in |
|---|---|---|---|---|
| secAnoD repository content (Dockerfiles, `entrypoint.sh` wrappers, smoke tests, `make-sample-pcap.py`, `sample.pcap`, CI configs, docs) | whole repo; the wrapper is `/usr/local/bin/<image>` in each image | Montimage | Apache-2.0 | [LICENSE](LICENSE) |
| mmt-dpi (v1.11.0, `d9775bf2`) | built from source in `mmt-image` and `rule-generator` (`/opt/mmt`); release `.deb` in `mmt-plugin-generator` | Montimage | Apache-2.0 | [Montimage/mmt-dpi](https://github.com/Montimage/mmt-dpi) |
| mmt-security (`a78a4fd4`) | `mmt-image` (`/opt/mmt/security`); `rule-generator` (`/home/agent/mmt-security`) | Montimage | Apache-2.0 | [Montimage/mmt-security](https://github.com/Montimage/mmt-security) |
| mmt-probe (`main`) | `mmt-image` (`/opt/mmt/probe`) | Montimage | Apache-2.0 | [Montimage/mmt-probe](https://github.com/Montimage/mmt-probe) |
| mmt-plugin (mmt-plugin-generator v0.2.0 wheel) | `mmt-plugin-generator` (`/opt/mmt-plugin`) | Montimage | Apache-2.0 | [Montimage/mmt-plugin-generator](https://github.com/Montimage/mmt-plugin-generator) |
| SecRuleGen (security-rule-generator v0.2.0, including `/skills`) | `rule-generator` (`/opt/secrulegen`, `/skills`) | Montimage | Apache-2.0 | [montimage-projects/security-rule-generator](https://github.com/montimage-projects/security-rule-generator) |
| cyberlab (v1.4.0, `530002fb`) | `rule-generator` (`/opt/cyberlab`) | Montimage | Apache-2.0 | [montimage-projects/cyberlab](https://github.com/montimage-projects/cyberlab) |
| mmt-operator (v1.7.8, `0453a39`; the official `ghcr.io/montimage/mmt-operator:v1.7.8` image, used as the base) | `mmt-operator` (`/opt/mmt/operator`) | Montimage | Apache-2.0 | [Montimage/mmt-operator](https://github.com/Montimage/mmt-operator) |
| EU emblem with the funding statement (`docs/images/eu-funded-pos.png`, `docs/images/eu-funded-neg.png`), unmodified files from the European Commission's official download centre | repo only | European Union | not covered by this repository's license; use governed by the EU emblem rules | [European Commission: communicating and raising EU visibility](https://commission.europa.eu/funding-tenders/managing-your-project/communicating-and-raising-eu-visibility_en) |
| Third-party content: the `ubuntu:24.04` base and its apt packages, the `node:22-alpine` base of `mmt-operator` (Node.js and Alpine packages) and mmt-operator's npm dependencies (`/opt/mmt/operator/node_modules`), the Docker CLI and compose plugin (from `docker:29.0.2-cli`), the `uv` 0.13.9 binary, Python packages (jinja2, markupsafe, SecRuleGen's locked dependencies) | inside the images only, not in this repo | their respective owners | their own licenses | upstream projects; see below |

## Contributions

Contributions are accepted under the repository license, Apache-2.0
(inbound = outbound, section 5 of the license). See
[CONTRIBUTING.md](CONTRIBUTING.md).

This repository includes contributions from SECASSURED project partners,
distributed under the repository license (Apache-2.0) with their agreement.

## Third-party software in the published images

The published images are aggregates. This repository's license covers only the
content listed above as Apache-2.0 and does not relicense anything else in the images.

- The Ubuntu packages (in `mmt-image`, `mmt-plugin-generator` and `rule-generator`)
  keep their own licenses, and some are copyleft. Examples, as
  their copyright files declare: in each of these images, `bash` and `coreutils` GPL-3+, `libc6`
  LGPL-2.1+; in `mmt-plugin-generator` and `rule-generator`, `make` GPL-3+ and `gcc-13`
  GPL-3+ with the GCC Runtime Library Exception; in `rule-generator`, `tshark` and the
  Wireshark libraries GPL-2+, `valgrind` GPL-2.0+, `git` and `python3-scapy` GPL-2.
- License texts: `/usr/share/doc/<package>/copyright` inside each Ubuntu-based image.
  `dpkg -l` inside it lists the exact package versions.
- Corresponding source for those versions is in the Ubuntu archive:
  `apt-get source <package>` (with deb-src enabled) or
  `https://launchpad.net/ubuntu/+source/<package>`.
- The Docker CLI and compose plugin, `uv` and the Python packages keep their upstream licenses.
- `mmt-operator` is Alpine-based: `apk info -vv` lists its Alpine packages, and each npm
  dependency declares its license in `/opt/mmt/operator/node_modules/<package>/package.json`;
  Node.js keeps its own license.
- For a written offer of source for a given published image, contact developer@montimage.eu.
