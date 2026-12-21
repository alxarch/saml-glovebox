// Package glovebox starts saml-glovebox processes and sends JSON-RPC requests to them.
//
// saml-glovebox is an executable for Linux that does the XML, SAML and cryptography work of a
// service. This package has a [Pool] of its processes, the types of the feed and publish modes, and
// the errors that tell a refusal of a request from a failure of a process.
//
// The package is experimental: each 0.0.x version can change the API with no compatibility.
//
// The package is for Unix systems: it uses process groups.
package glovebox
