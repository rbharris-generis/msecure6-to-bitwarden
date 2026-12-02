"""Offline converter from an mSecure 6 CSV export to Bitwarden JSON.

Modules:
    parser   -- reads the mSecure CSV layout into ParsedRecord objects
    convert  -- maps ParsedRecord objects to Bitwarden import dictionaries
    cli      -- command line entry point, file-safety checks, run summary

Standard library only. The tool makes no network calls.
"""

__version__ = "0.1.0"
