# Console Graph view: before and after (PR #123)

`before.png` and `after.png` are **headless renders of the console window from a made-up sample report**, not data from any real machine: about 45 services, 40 `planarian-hold@<unit>` helpers, a failed unit, a held unit (with a box of its own, and one without: its helper is the only thing shown), an idle unmanaged helper (hidden), a unit left alone and a stale unit. Both were drawn with the same sample by the same harness (iced's software renderer, 1100 px wide, the fonts available in the build container, channels swapped from BGRA), so they compare the layout, not the colours or fonts of a desktop.

The harness is a throwaway test and is not in the repository.
