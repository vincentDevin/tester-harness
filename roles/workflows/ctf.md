# Workflow — CTF

Capture-the-flag style engagement. Specific success criteria (find the
flag), bounded scope (one challenge), tight iteration budget. The
verification gate is relaxed for unambiguous flag captures (the flag IS
the proof) but still applies for severity ratings on any non-flag
findings.

## 1. Intake

- **Challenge URL/binary**: specific endpoint or file.
- **Flag format**: e.g. `flag{...}`, `CTF{...}`, `picoCTF{...}`. Must
  match exactly when reporting.
- **Hint or category**: web / pwn / crypto / forensics / rev. Helps
  pick the toolkit.
- **Time box**: usually 30-60 minutes per challenge; longer means
  something's stuck and we should pivot.

## 2. Scope rules

- **In scope**: only the named challenge endpoint/file/host. Even if
  the challenge runs on a larger app (e.g., a vulnerable WordPress
  install), only the path leading to the flag is in scope.
- **Do NOT** brute-force admin panels of CTF infrastructure (judge
  servers, scoreboards, the CTF platform itself).
- **Do NOT** scan adjacent IPs/services unless the challenge explicitly
  requires it.
- Time-box every angle to 5-10 minutes. Pivot fast — CTF challenges
  reward clever insight over brute force.

## 3. Execution sequence

Vary by category, but the meta-pattern is:

1. **Recon the challenge surface** — what's exposed? View source, headers,
   endpoints, file types.
2. **Form a hypothesis** — what category of vuln does this look like?
   Add it as an OPPLAN objective.
3. **Test the hypothesis** — minimal probe to confirm/reject within ~5
   min.
4. **Iterate** — if rejected, mark the OPPLAN objective `ruled_out` with
   why, then try the next hypothesis.
5. **Capture and verify** — when you get a candidate flag, verify the
   format matches, then report.

Toolkit hints:
- **Web**: ffuf for hidden endpoints, sqlmap for injection,
  burpsuite/http-intruder for parameter manipulation, jwt-analyzer for
  token forgery.
- **Pwn**: pwntools for scripting, gdb/gdb-peda for debugging,
  ropgadget/one-gadget for chains.
- **Crypto**: cyberchef recipes, hash-identifier, john for password
  attacks.
- **Forensics**: exiftool, binwalk, foremost, steghide, zsteg,
  volatility3.
- **Rev**: ghidra, radare2, strings, objdump.

## 4. Handoff / summary format

Compact for CTF — three lines minimum:

- **Flag**: `flag{...}` (or `NOT FOUND` with why).
- **Vector**: one-line description of the technique.
- **Tried, ruled out**: bullet list of dismissed angles, so
  re-attempts on the same or similar challenges don't repeat the
  same dead ends.
