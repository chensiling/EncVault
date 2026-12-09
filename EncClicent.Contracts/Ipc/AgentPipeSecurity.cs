using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

namespace EncClicent.Contracts.Ipc;

/// <summary>
/// 管道 ACL（Doc 12.3：UI 是普通用户，Agent 是 SYSTEM，两者不是同一账户，
/// 所以不能用 CurrentUserOnly）。这里给已认证用户读写权，给 SYSTEM 和
/// Administrators 完全控制权——最小集合，不放开 Everyone。
/// </summary>
public static class AgentPipeSecurity
{
    /// <summary>构造服务端管道的安全描述符。</summary>
    public static PipeSecurity Create()
    {
        var security = new PipeSecurity();

        var authenticatedUsers = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
        security.AddAccessRule(new PipeAccessRule(
            authenticatedUsers,
            PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
            AccessControlType.Allow));

        var localSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        security.AddAccessRule(new PipeAccessRule(localSystem, PipeAccessRights.FullControl, AccessControlType.Allow));

        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        security.AddAccessRule(new PipeAccessRule(administrators, PipeAccessRights.FullControl, AccessControlType.Allow));

        return security;
    }
}
