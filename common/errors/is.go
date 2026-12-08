package errors

import "errors"

// Is reports whether any error in err's tree matches target. It is the
// standard library's errors.Is, re-exported so that code importing this
// package as "errors" can match wrapped errors without a second import.
func Is(err, target error) bool {
	return errors.Is(err, target)
}

// As finds the first error in err's tree that matches target and, if one is
// found, sets target to that error value and returns true. It is the standard
// library's errors.As, re-exported for the same reason as Is.
func As(err error, target any) bool {
	return errors.As(err, target)
}
