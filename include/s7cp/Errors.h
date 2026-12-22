//
// Errors.h
//
// Library: s7commplus
// Package: Core
// Module:  Errors
//
// Error codes and exception class.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#ifndef S7CP_Errors_INCLUDED
#define S7CP_Errors_INCLUDED


#include "s7cp/Export.h"
#include <stdexcept>
#include <string>


namespace s7cp {


enum class Error
	/// Error codes reported by the client and the simulator.
{
	Ok = 0,             /// Operation succeeded.
	TcpConnectFailed,   /// Could not open a TCP connection.
	TcpSendFailed,      /// TCP send failed.
	TcpReceiveFailed,   /// TCP receive failed.
	TlsHandshakeFailed, /// TLS negotiation or certificate verification failed.
	TlsError,           /// TLS communication failed.
	CotpConnectFailed,  /// COTP connection setup failed.
	ProtocolError,      /// Malformed or unexpected protocol frame.
	ShortRead,          /// Input ended while decoding a value.
	SessionError,       /// Session setup failed.
	NotConnected,       /// No session is open.
	Timeout,            /// Operation timed out.
	PlcError,           /// The PLC returned a nonzero status.
	AccessDenied,       /// The PLC denied access.
	Unsupported,        /// The requested operation or type is unsupported.
	ProgramChanged      /// The PLC data block changed after the last browse.
};


S7CP_API const char* toString(Error e) noexcept;
	/// Returns a description of the error code.


class S7CP_API S7cpException: public std::runtime_error
	/// Reports an error code and the context of the failed operation.
{
public:
	S7cpException(Error err, const std::string& what);
		/// Creates an exception with the given error code and message.

	Error error() const noexcept;
		/// Returns the error code.

private:
	Error _err;
};


//
// inlines
//
inline S7cpException::S7cpException(Error err, const std::string& what):
	std::runtime_error(what),
	_err(err)
{
}


inline Error S7cpException::error() const noexcept
{
	return _err;
}


} // namespace s7cp


#endif // S7CP_Errors_INCLUDED
