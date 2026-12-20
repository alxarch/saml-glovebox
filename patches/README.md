# Patches of the libraries

`NAME-*.patch` is a change of the library NAME that is not in a release, for example
`xmlsec1-*.patch`. `mk/deps/xmlsec1.mk` applies each patch of xmlsec. The start of the file
states the reason. `tools/update-library.py` deletes a patch when the new release has the change.
