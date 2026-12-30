# A2E Runtime package qualification

The first source candidate is `v1-rc.1`.

- Reproduce the [Djinn package](djinn.md) in two clean checkouts at the same revision and compare SHA-256 digests.
- Compare the archive with the selected Git files, including the native sources, scripts and tests. Run the offline suite from an extracted copy.
- Verify that an unstaged change to a selected source fails packaging. Keep local keys, generated images and SDK builds outside the archive.
- Record the signed Antimatter comparison separately, with the release SDK and matching adapter sources identified.

Advance the package version only after recording the results in the release review.
