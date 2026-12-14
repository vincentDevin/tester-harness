package grpcschema

import "errors"

// MaxSetBytes bounds one descriptor set file.
const MaxSetBytes = 16 << 20

// ErrNoRuntime is every schema call's answer in a build without the
// protobuf runtime.
var ErrNoRuntime = errors.New("grpcschema: this build has no protobuf runtime; pass the message as bytes (data_base64)")
