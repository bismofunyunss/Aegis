using Aegis.Contracts;

namespace Aegis.App.Ipc;

public sealed class IpcException : Exception
{
    public IpcException(
        IpcErrorCode errorCode,
        string message)
        : base(message)
    {
        ErrorCode = errorCode;
    }

    public IpcException(
        IpcErrorCode errorCode,
        string message,
        Exception innerException)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }

    public IpcErrorCode ErrorCode { get; }
}