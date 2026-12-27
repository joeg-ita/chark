package external

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/external/pluginpb"
)

// causes are the errors that must be recognized on the other side.
var causes = []struct {
	err  error
	kind pluginpb.Cause_Kind
}{
	{fs.ErrNotExist, pluginpb.Cause_NOT_EXIST},
	{fs.ErrPermission, pluginpb.Cause_PERMISSION},
	{fs.ErrInvalid, pluginpb.Cause_INVALID},
	{plugin.ErrNotArchive, pluginpb.Cause_NOT_ARCHIVE},
	{plugin.ErrNoContent, pluginpb.Cause_NO_CONTENT},
	{plugin.ErrPermanent, pluginpb.Cause_PERMANENT},
}

// toStatus prepares an error for the other side.
func toStatus(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, err.Error())
	}
	st := status.New(codes.Unknown, err.Error())
	for _, c := range causes {
		if errors.Is(err, c.err) {
			if d, derr := st.WithDetails(&pluginpb.Cause{Kind: c.kind}); derr == nil {
				st = d
			}
			break
		}
	}
	return st.Err()
}

// remoteError is an error of the other side, with its text and its cause.
type remoteError struct {
	msg   string
	cause error
}

func (e *remoteError) Error() string { return e.msg }
func (e *remoteError) Unwrap() error { return e.cause }

// fromStatus is the opposite of toStatus.
func fromStatus(err error) error {
	if err == nil || err == io.EOF {
		return err
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.Canceled:
		return &remoteError{st.Message(), context.Canceled}
	case codes.DeadlineExceeded:
		return &remoteError{st.Message(), context.DeadlineExceeded}
	case codes.Unavailable:
		return fmt.Errorf("the plugin stopped: %s", st.Message())
	}
	for _, d := range st.Details() {
		if k, ok := d.(*pluginpb.Cause); ok {
			for _, c := range causes {
				if c.kind == k.Kind {
					return &remoteError{st.Message(), c.err}
				}
			}
		}
	}
	return errors.New(st.Message())
}
