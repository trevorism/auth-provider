package com.trevorism.auth.errors

class CredentialStoreException extends RuntimeException {
    CredentialStoreException(String message) {
        super(message)
    }

    CredentialStoreException(String message, Throwable cause) {
        super(message, cause)
    }
}
