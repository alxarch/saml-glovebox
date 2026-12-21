// Package glovebox starts saml-glovebox processes and sends JSON-RPC requests to them.
//
// saml-glovebox is an executable for Linux that does the XML, SAML and cryptography work of a
// service. This package has a [Pool] of its processes, the types of the feed and publish modes, and
// the errors that tell a refusal of a request from a failure of a process.
//
// The package is for Unix systems: it uses process groups.
//
// The import path ends in "go", and the name of the package is glovebox:
//
//	import glovebox "github.com/alxarch/saml-glovebox/go"
package glovebox
