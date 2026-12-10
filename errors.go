package main

import "errors"

var errNoFiles = errors.New("no items provided in request")
var errExternalDisabled = errors.New("external_mode is off")
var errBadToken = errors.New("missing or incorrect token")
var errNoIP = errors.New("no ip provided in request")
