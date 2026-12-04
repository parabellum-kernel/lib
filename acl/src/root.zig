pub const core = @import("core.zig");
pub const network = @import("network.zig");

pub const PermissionMask = core.PermissionMask;
pub const SubjectContext = core.SubjectContext;
pub const ResourceMeta = core.ResourceMeta;
pub const PermissionDef = core.PermissionDef;
pub const PermissionSchema = core.PermissionSchema;
pub const GenericCrudSchema = core.GenericCrudSchema;
pub const ContainerTreeSchema = core.ContainerTreeSchema;
pub const NetworkTrafficSchema = core.NetworkTrafficSchema;
pub const Effect = core.Effect;
pub const AceSubject = core.AceSubject;
pub const InheritanceFlags = core.InheritanceFlags;
pub const Ace = core.Ace;
pub const Acl = core.Acl;
pub const CombiningMode = core.CombiningMode;
pub const EvalOptions = core.EvalOptions;
pub const EffectivePermissions = core.EffectivePermissions;
pub const TraceEntry = core.TraceEntry;
pub const AclEvalTrace = core.AclEvalTrace;
pub const AclStorePort = core.AclStorePort;
pub const OwnedAcl = core.OwnedAcl;

pub const computeEffectivePermissions = core.computeEffectivePermissions;
pub const evaluate = core.evaluate;
pub const deriveChildAcl = core.deriveChildAcl;
pub const canonicalize = core.canonicalize;
pub const validate = core.validate;
pub const encode = core.encode;
pub const decode = core.decode;

pub const NetworkEffect = network.NetworkEffect;
pub const PortRange = network.PortRange;
pub const NetworkTarget = network.NetworkTarget;
pub const NetworkRule = network.NetworkRule;
pub const NetworkCombiningMode = network.NetworkCombiningMode;
pub const NetworkEvalOptions = network.NetworkEvalOptions;
pub const NetworkDecision = network.NetworkDecision;
pub const matchHostGlob = network.matchHostGlob;
pub const ruleMatches = network.ruleMatches;
pub const evaluateNetworkAcl = network.evaluateNetworkAcl;

test {
    _ = core;
    _ = network;
}
