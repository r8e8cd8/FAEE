package com.faee.unidbg.dart.execution;

/** 执行失败（参数无效、现场未准备、约定不支持等）。 */
public class DartExecutionException extends RuntimeException {
    public DartExecutionException(String message) {
        super(message);
    }

    public DartExecutionException(String message, Throwable cause) {
        super(message, cause);
    }
}
