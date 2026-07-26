"""
Anthardrishti v5 — Reachability package.

Determines whether a SUPPLIED target is reachable. This is not a network
discovery/sweep layer (no subnet scanning, no finding unknown hosts) --
that capability remains explicitly out of scope, as documented in
KNOWN_LIMITATIONS.md. This package only answers "is the IP I was given
up?" for a caller-supplied target, using the most accurate method
available for that target's address class.
"""
