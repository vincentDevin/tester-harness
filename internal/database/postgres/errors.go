package postgres

import "errors"

var ErrNotFound = errors.New("not found")

// ErrNotInProgress marks a change refused because the engagement has finished.
var ErrNotInProgress = errors.New("is not in progress")

// ErrNotFinished marks what only a finished engagement allows, refused
// because it is not finished yet.
var ErrNotFinished = errors.New("is not finished")
