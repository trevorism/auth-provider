package com.trevorism.auth.signing

class SigningException extends RuntimeException {
    SigningException(String message) {
        super(message)
    }

    SigningException(String message, Throwable cause) {
        super(message, cause)
    }
}
