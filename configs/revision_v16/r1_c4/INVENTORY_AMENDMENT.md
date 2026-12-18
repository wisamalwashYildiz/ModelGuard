Protocol: MG-V16-R1C4-P01
Amendment: Generalized Git inventory handling

Regular tracked files are measured using SHA-256.

Symbolic links are recorded using their Git object
identities, stored target strings, and membership
in the declared application source boundary.

Git submodule entries are recorded using their
committed object identities.

Special entries inside the application source
boundary require explicit dependency coverage review.
Their Git identities do not establish runtime
target integrity or semantic preservation.

The complete committed Git tree is retrieved
in one operation per repository.

This implementation correction was made before
controlled mutation development. No experimental
obligations or evaluation criteria were changed.
