# ICSA-25-035-03: Elber Communications Equipment

Source type: CISA ICS advisory
Initial release: 2025-02-04
Current release: 2025-02-04
Critical infrastructure sectors: Communications
Countries/areas deployed: Worldwide
Company headquarters location: Italy
Reported by: Gjoko Krstic (Zero Science Lab)

## Summary

Successful exploitation of these vulnerabilities could allow an attacker unauthorized administrative access to the affected device.

## Affected products

- Signum DVB-S/S2 IRD
- Cleber/3 Broadcast Multi-Purpose Platform
- Reble610 M/ODU XPIC IP-ASI-SDH
- ESE DVB-S/S2 Satellite Receiver
- Wayber Analog/Digital Audio STL

## Vulnerabilities

### CVE-2025-0674 (Authentication Bypass Using an Alternate Path or Channel)

Multiple Elber products are affected by an authentication bypass vulnerability which allows unauthorized access to the password management functionality. Attackers can exploit this issue by manipulating the endpoint to overwrite any user's password within the system. This grants them unauthorized administrative access to protected areas of the application, compromising the device's system security.
Severity: CVSS 3.1 base score 9.8 (CRITICAL)
Remediation (vendor_fix): Elber does not plan to mitigate these vulnerabilities because this equipment is end of life or almost end of life. Users of affected versions of Elber Signum DVB-S/S2 IRD, Cleber/3 Broadcast Multi-Purpose Platform, Reble610 M/ODU XPIC IP-ASI-SDH, ESE DVB-S/S2 Satellite Receiver, and Wayber Analog/Digital Audio STL are invited to contact Elber customer support for additional information.

### CVE-2025-0675 (Hidden Functionality)

Multiple Elber products suffer from an unauthenticated device configuration and client-side hidden functionality disclosure.
Severity: CVSS 3.1 base score 7.5 (HIGH)
Remediation (vendor_fix): Elber does not plan to mitigate these vulnerabilities because this equipment is end of life or almost end of life. Users of affected versions of Elber Signum DVB-S/S2 IRD, Cleber/3 Broadcast Multi-Purpose Platform, Reble610 M/ODU XPIC IP-ASI-SDH, ESE DVB-S/S2 Satellite Receiver, and Wayber Analog/Digital Audio STL are invited to contact Elber customer support for additional information.

## Recommended practices

- CISA recommends users take defensive measures to minimize the risk of exploitation of this these vulnerabilities, such as:
- Minimize network exposure for all control system devices and/or systems, ensuring they are not accessible from the internet.
- Locate control system networks and remote devices behind firewalls and isolating them from business networks.
