# Security and handling

Do not place NAND dumps, extracted firmware, credentials, certificates, MAC
addresses, serial numbers or private logs in this repository. Review the Git
index and staged diff before publication; `.gitignore` cannot remove secrets
already committed. All hardware operations require a separate, explicit
procedure and are outside these analysis tools.
