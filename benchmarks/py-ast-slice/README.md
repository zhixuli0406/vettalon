# Python AST slicing clean-room benchmark

Each split contains 24 independently authored, static-only cases. Three cases
occupy each cell of command or path, same-file or cross-file, and input-flow
or guarded/constant. The test labels a supplied synthetic finding and checks
its static classification. It also verifies positive finding retention in
JSON and SARIF. The fixtures contain no third-party source or exploit payloads
and are never executed.

Synthetic results do not measure real-world detection rates. The boundary
fixtures exercise exclusions and incomplete slices separately from the score.

The manifest hashes sorted UTF-8 lines in the form
`<lowercase SHA-256><two spaces><relative POSIX path><LF>`. It includes every
file in the split, including its ground truth. The test compares file hashes
across the splits and verifies both frozen digests against constants in the test.
A name- and literal-normalized AST skeleton also rejects structural duplicates
between splits. Holdout covers guards, wrapper defaults, aliases, keyword
forwarding and multi-statement data flow.

| Split | Ground truth SHA-256 | Manifest SHA-256 |
| --- | --- | --- |
| tuning | `e9bfd73916bce3f588645b3ef96a21d26f1f7ad727690207203700a4b125e2f3` | `93cfb6d03d4bb14ba3c543e7675c092b0c8eb63474950bbf1fc2d85af4c4077f` |
| holdout | `1b26ee50946635a7aa48d338db3127551104681aa4a935fa81904a0016282c63` | `03f703e82ccb5db97338ebdc6b79aacaf0281acf6312262e1a8c6c5775f6aeb9` |
