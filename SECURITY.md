# Security Policy

## Supported Versions

Security reports are accepted for the latest version on the `main` branch. Other versions may not receive security fixes; please upgrade to the latest version before reporting an issue when practical.

| Version | Supported |
| --- | --- |
| Latest `main` | Yes |
| Older versions | No guarantee |

## Reporting a Vulnerability

Please report suspected vulnerabilities privately using GitHub's **Report a vulnerability** feature on this repository's **Security** tab. Do not open a public issue or pull request for an unpatched vulnerability.

Include the affected version or commit, relevant configuration and environment, a clear description of the impact, and reproduction steps or a proof of concept that uses only systems you own or are explicitly authorized to test. Remove credentials, tokens, private keys, target identifiers, and other sensitive information from reports and logs. Do not include live targets or data from third parties.

The maintainer will review the report and may follow up through GitHub. Please allow time for investigation and coordinated disclosure; no fixed response or resolution time is guaranteed.

## Safe and Authorized Use

Intruder performs active network discovery and service checks, including authentication testing. Run it only against systems and networks you own or have explicit permission to assess, and stay within the documented scope and rate limits of the engagement. Use test accounts where possible, avoid disrupting services, protect any collected findings, and securely remove test data when it is no longer needed.