# Third-party notices

PortCrest 2612.13 bundles local DLP detectors inspired by permissively licensed open-source projects. No AGPL code, TruffleHog rules, or `secrets-patterns-db` content is included.

## Secrets pack

Pattern ideas follow publicly documented token shapes from:

- Gitleaks — MIT License — https://github.com/gitleaks/gitleaks
- Kingfisher — Apache License 2.0 — https://github.com/mongodb/kingfisher

The detectors in this repository are original Go regular expressions. They are not copied rule files.

## PII / PCI / HIPAA pack

Pattern ideas follow publicly documented entity types from:

- Microsoft Presidio — MIT License — https://github.com/microsoft/presidio

Credit-card matches require a Luhn checksum. IBAN matches require a mod-97 checksum. Passport, driver-license, medical-record, and date-of-birth matches require nearby context keywords.

## Antivirus engines

See [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) for ClamAV and YARA, which run as separate programs.
