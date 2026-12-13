# Primary references

Reviewed when preparing v0.1.0. These references inform file-format handling and review guidance; the toolkit is independently written and is not endorsed by these projects.

| Topic | Reference | Use in this project |
| --- | --- | --- |
| Nmap XML | [Nmap XML output](https://nmap.org/book/output-formats-xml-output.html) | Parse structured saved output and preserve service metadata |
| XML parser | [Python Expat interface](https://docs.python.org/3/library/pyexpat.html) | Event callbacks and entity/DTD handling |
| XML security | [Python XML security](https://docs.python.org/3/library/xml.html#xml-security) | Understand parser risks and use patched runtimes |
| Capture format | [Wireshark libpcap format](https://wiki.wireshark.org/Development/LibpcapFileFormat) | PCAP headers, byte order, and timestamp variants |
| HTTP headers | [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) | Contextual hardening review rather than a universal score |
| Test automation | [GitHub Python CI guidance](https://docs.github.com/en/actions/tutorials/build-and-test-code/python) | Python matrix and reproducible checks |

GitHub Actions are pinned to the commit objects resolved from the official `actions/checkout` and `actions/setup-python` v6 tags at setup. Dependabot monitors action updates. Pinning does not replace reviewing future updates.
