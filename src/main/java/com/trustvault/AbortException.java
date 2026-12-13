package com.trustvault;

public class AbortException extends RuntimeException {
    private final int status;

    public AbortException(int status, String message) {
        super(message);
        this.status = status;
    }

    public int getStatus() {
        return status;
    }
}
