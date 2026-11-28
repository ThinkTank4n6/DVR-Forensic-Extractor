# Contributing to DVR Forensic Extractor (DFX)

DFX's results may be challenged in court. Every format, signature and line of code has
to be explainable: where it came from, and how it was tested. These rules exist for that.

## Clean-room rule

**Allowed sources**

* Recorders you own or control, and drives you recorded yourself (see the *DFX Test DVR
  Recording Protocol*).
* Published research papers and public specifications, cited in the code or signature notes.
* Running other tools, including commercial ones, **as a black box** to cross-check DFX's
  results on the same test image. Comparing outputs is validation, not copying.

**Not allowed**

* Decompiling, disassembling, unpacking or otherwise reverse-engineering any commercial
  forensic tool (for example Magnet DVR Examiner, Magnet Witness, HX DVR), or using anything
  obtained that way: code, signatures, format notes, offsets.
* Content from licensed manuals or training material you are not allowed to publish.
* Casework: no evidence images, video or details from real cases, in code, tests, issues or
  validation records.
* Footage of people who did not agree to be recorded.

## Validation records

New records go in `validations/<signature id>/` as the `.json` + `.html` pair DFX's
**Share...** button creates (Signatures > Validate > Share...). Before opening the pull request:

1. Run `DFX-cli.exe registry verify validations` - it must report 0 problems.
2. Fill in the recorder make, model, firmware and source type honestly. Use `unknown` rather
   than guess. "Recorder export" and "raw recorder drive" are different claims.
3. Don't edit a record or its report by hand. Any change breaks its hash and DFX marks it invalid.

## Sign-off

Every commit carries a sign-off line (`git commit -s`):

    Signed-off-by: Your Name <you@agency.gov>

By signing off you state that:

> I wrote or recorded this contribution myself from my own test equipment and public
> sources, following the clean-room rule above. It contains no casework material and
> nothing taken from commercial forensic software.

## Code changes

* Tests must pass: `python -m pytest -q`.
* A change that alters what DFX recovers or reports needs a test that shows it.
* Changing a signature definition makes its validation records stop applying (they show
  as "definition-changed"); re-validate after the change.
