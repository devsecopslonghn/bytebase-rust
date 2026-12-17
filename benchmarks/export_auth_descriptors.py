#!/usr/bin/env python3
"""Extract v1 messages used by the public authentication transport, preserving wire fields."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile
from verify_http import PIN

PROGRAM = r'''package main
import (
    "os"
    "google.golang.org/genproto/googleapis/rpc/errdetails"
    validate "buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
    "google.golang.org/protobuf/types/known/timestamppb"
    "google.golang.org/protobuf/reflect/protoreflect"
    v1 "github.com/bytebase/bytebase/backend/generated-go/v1"
    "google.golang.org/protobuf/proto"
    "google.golang.org/protobuf/reflect/protodesc"
    d "google.golang.org/protobuf/types/descriptorpb"
    "google.golang.org/protobuf/types/known/durationpb"
)
func message(m proto.Message) *d.DescriptorProto {
    return protodesc.ToDescriptorProto(m.ProtoReflect().Descriptor())
}
func main() {
    profile := message(&v1.WorkspaceProfileSetting{})
    duration := protodesc.ToFileDescriptorProto(durationpb.File_google_protobuf_duration_proto)
    timestamp := protodesc.ToFileDescriptorProto(timestamppb.File_google_protobuf_timestamp_proto)
    mask := protodesc.ToFileDescriptorProto((&v1.UpdateProjectRequest{}).ProtoReflect().Descriptor().Fields().ByName("update_mask").Message().ParentFile())
    color := (&v1.Label{}).ProtoReflect().Descriptor().Fields().ByName("color").Message().ParentFile()
    wrappers := color.Imports().Get(0).FileDescriptor
    binding := (&v1.Binding{}).ProtoReflect().Descriptor().Fields()
    expr := binding.ByName("condition").Message().ParentFile()
    syntax := binding.ByName("parsed_expr").Message().ParentFile()
    statusFile:=(&v1.AuditLog{}).ProtoReflect().Descriptor().Fields().ByName("status").Message().ParentFile()
    file := &d.FileDescriptorProto{
        Name:proto.String("auth.proto"), Package:proto.String("bytebase.v1"), Syntax:proto.String("proto3"),
        Dependency:[]string{duration.GetName(),timestamp.GetName(),color.Path(),mask.GetName(),expr.Path(),syntax.Path(),statusFile.Path(),"google/protobuf/any.proto","google/protobuf/struct.proto"},
        MessageType:[]*d.DescriptorProto{
            message(&v1.TestWebhookRequest{}),message(&v1.TestWebhookResponse{}),
            message(&v1.AddWebhookRequest{}),message(&v1.UpdateWebhookRequest{}),message(&v1.RemoveWebhookRequest{}),
            message(&v1.SetIamPolicyRequest{}),message(&v1.GetIamPolicyRequest{}),message(&v1.IamPolicy{}),message(&v1.Binding{}),
            message(&v1.DeleteProjectRequest{}),message(&v1.BatchDeleteProjectsRequest{}),message(&v1.UpdateProjectRequest{}),message(&v1.UndeleteProjectRequest{}),message(&v1.CreateProjectRequest{}),message(&v1.GetProjectRequest{}),message(&v1.BatchGetProjectsRequest{}),message(&v1.BatchGetProjectsResponse{}),message(&v1.SearchProjectsRequest{}),message(&v1.SearchProjectsResponse{}),message(&v1.ListProjectsRequest{}),message(&v1.ListProjectsResponse{}),message(&v1.Project{}),
            message(&v1.Webhook{}),message(&v1.Activity{}),message(&v1.Label{}),message(&v1.SharePointDestination{}),
            message(&v1.PermissionDeniedDetail{}),
            message(&v1.GetActuatorInfoRequest{}), message(&v1.ActuatorInfo{}),message(&v1.SampleInfo{}),message(&v1.MCPSetting{}),
            message(&v1.GetAuthenticationInfoRequest{}), message(&v1.AuthenticationInfo{}),
            message(&v1.Restriction{}), message(&v1.LoginIdentityProvider{}),
            message(&v1.AuthorizationRequest{}), profile,
            message(&v1.StartMFAEnrollmentRequest{}), message(&v1.StartMFAEnrollmentResponse{}), message(&v1.EnableMFARequest{}), message(&v1.DisableMFARequest{}),
            message(&v1.RegenerateRecoveryCodesRequest{}), message(&v1.RegenerateRecoveryCodesResponse{}), message(&v1.ConfirmRecoveryCodesRequest{}),
            message(&v1.CredentialProof{}), message(&v1.ChangePasswordRequest{}), message(&v1.RequestReauthCodeRequest{}), message(&v1.UpdateEmailRequest{}), message(&v1.CreateUserRequest{}), message(&v1.UpdateUserRequest{}),
            message(&v1.DeleteUserRequest{}), message(&v1.UndeleteUserRequest{}),
            message(&v1.ListUsersRequest{}), message(&v1.ListUsersResponse{}),
            message(&v1.GetUserRequest{}), message(&v1.BatchGetUsersRequest{}), message(&v1.BatchGetUsersResponse{}),
            message(&v1.IdentityProvider{}), message(&v1.IdentityProviderConfig{}), message(&v1.OAuth2IdentityProviderConfig{}), message(&v1.OIDCIdentityProviderConfig{}), message(&v1.LDAPIdentityProviderConfig{}), message(&v1.FieldMapping{}),
            message(&v1.TestIdentityProviderRequest{}), message(&v1.TestIdentityProviderResponse{}), message(&v1.OAuth2IdentityProviderTestRequestContext{}), message(&v1.OIDCIdentityProviderTestRequestContext{}), message(&v1.LDAPIdentityProviderTestRequestContext{}),
            message(&v1.CreateIdentityProviderRequest{}), message(&v1.UpdateIdentityProviderRequest{}), message(&v1.DeleteIdentityProviderRequest{}),
            message(&v1.GetIdentityProviderRequest{}), message(&v1.ListIdentityProvidersRequest{}), message(&v1.ListIdentityProvidersResponse{}),
            message(&v1.ExportRequest{}),message(&v1.ExportResponse{}),
            message(&v1.QueryRequest{}),message(&v1.QueryResponse{}),message(&v1.QueryOption{}),
            message(&v1.QueryResult{}),message(&v1.QueryRow{}),message(&v1.RowValue{}),message(&v1.MaskingReason{}),
            message(&v1.QueryHistory{}), message(&v1.GetQueryHistoryRequest{}), message(&v1.SearchQueryHistoriesRequest{}), message(&v1.SearchQueryHistoriesResponse{}), message(&v1.ListQueryHistoriesRequest{}), message(&v1.ListQueryHistoriesResponse{}),
            message(&v1.ExportAuditLogsRequest{}),message(&v1.ExportAuditLogsResponse{}),
            message(&v1.SearchAuditLogsRequest{}), message(&v1.SearchAuditLogsResponse{}), message(&v1.AuditLog{}),
            message(&v1.RequestMetadata{}), message(&v1.MCPDelegation{}), message(&v1.FederatedIdentity{}),
            message(&v1.AuditData{}),message(&v1.PolicyDelta{}),message(&v1.BindingDelta{}),
            message(&v1.SavedQuery{}), message(&v1.SavedQueryPolicy{}), message(&v1.SavedQueryBinding{}),
            message(&v1.GetSavedQueryRequest{}), message(&v1.GetSavedQueryPolicyRequest{}), message(&v1.SetSavedQueryPolicyRequest{}), message(&v1.UpdateSavedQueryStarRequest{}),
            message(&v1.DeleteSavedQueryRequest{}),message(&v1.MoveMySavedQueriesRequest{}),message(&v1.MoveMySavedQueriesResponse{}),
            message(&v1.ListSavedQueriesRequest{}),message(&v1.ListSavedQueriesResponse{}),
            message(&v1.SearchSavedQueriesRequest{}),message(&v1.SearchSavedQueriesResponse{}),
            message(&v1.SearchSavedQueryFoldersRequest{}),message(&v1.SearchSavedQueryFoldersResponse{}),
            message(&v1.CreateSavedQueryRequest{}),
            message(&v1.UpdateSavedQueryRequest{}),
            message(&v1.BatchParseRequest{}),message(&v1.BatchParseResponse{}),
            message(&v1.BatchDeparseRequest{}),message(&v1.BatchDeparseResponse{}),
            message(&v1.ListReviewConfigsRequest{}),
            message(&v1.GetReviewConfigRequest{}),
            message(&v1.ListReviewConfigsResponse{}),message(&v1.ReviewConfig{}),message(&v1.SQLReviewRule{}),
            message(&v1.CreateReviewConfigRequest{}),
            message(&v1.UpdateReviewConfigRequest{}),
            message(&v1.DeleteReviewConfigRequest{}),
            message(&v1.DeletePolicyRequest{}),
            message(&v1.CreatePolicyRequest{}), message(&v1.UpdatePolicyRequest{}),
            message(&v1.ListDatabaseGroupsRequest{}),
            message(&v1.GetDatabaseGroupRequest{}),
            message(&v1.CreateDatabaseGroupRequest{}),
            message(&v1.UpdateDatabaseGroupRequest{}),
            message(&v1.DeleteDatabaseGroupRequest{}),
            message(&v1.ListDatabaseGroupsResponse{}),
            message(&v1.DatabaseGroup{}),
            message(&v1.ListDatabasesRequest{}),
            message(&v1.ListDatabasesResponse{}),
            message(&v1.SearchDatabasesRequest{}),
            message(&v1.SearchDatabasesResponse{}),
            message(&v1.SyncDatabaseRequest{}),
            message(&v1.SyncDatabaseResponse{}),
            message(&v1.BatchSyncDatabasesRequest{}),
            message(&v1.BatchSyncDatabasesResponse{}),
            message(&v1.UpdateDatabaseRequest{}),
            message(&v1.BatchUpdateDatabasesRequest{}),
            message(&v1.BatchUpdateDatabasesResponse{}),
            message(&v1.GetDatabaseSchemaRequest{}),
            message(&v1.DatabaseSchema{}),
            message(&v1.GetDatabaseSDLSchemaRequest{}),message(&v1.DatabaseSDLSchema{}),
            message(&v1.GetSchemaStringRequest{}),message(&v1.GetSchemaStringResponse{}),
            message(&v1.GetDatabaseMetadataRequest{}),
            message(&v1.DiffMetadataRequest{}),
            message(&v1.DiffMetadataResponse{}),
            message(&v1.DiffSchemaRequest{}),
            message(&v1.DiffSchemaResponse{}),
            message(&v1.DatabaseMetadata{}),
            message(&v1.EventTriggerMetadata{}),
            message(&v1.LinkedDatabaseMetadata{}),
            message(&v1.ForeignServerMetadata{}),
            message(&v1.ForeignDataWrapperMetadata{}),
            message(&v1.SchemaMetadata{}),
            message(&v1.UserDefinedTypeMetadata{}),
            message(&v1.DomainMetadata{}),
            message(&v1.SynonymMetadata{}),
            message(&v1.CollationMetadata{}),
            message(&v1.RangeTypeMetadata{}),
            message(&v1.SchemaIndexMetadata{}),
            message(&v1.EnumTypeMetadata{}),
            message(&v1.CompositeTypeMetadata{}),
            message(&v1.CompositeTypeAttribute{}),
            message(&v1.EventMetadata{}),
            message(&v1.SequenceMetadata{}),
            message(&v1.TriggerMetadata{}),
            message(&v1.ExternalTableMetadata{}),
            message(&v1.TableMetadata{}),
            message(&v1.ColumnFamilyMetadata{}),
            message(&v1.PolicyMetadata{}),
            message(&v1.PeriodMetadata{}),
            message(&v1.SystemTimeMetadata{}),
            message(&v1.CheckConstraintMetadata{}),
            message(&v1.RuleMetadata{}),
            message(&v1.ExcludeConstraintMetadata{}),
            message(&v1.TablePartitionMetadata{}),
            message(&v1.ColumnMetadata{}),
            message(&v1.GenerationMetadata{}),
            message(&v1.ViewMetadata{}),
            message(&v1.DependencyColumn{}),
            message(&v1.MaterializedViewMetadata{}),
            message(&v1.DependencyTable{}),
            message(&v1.FunctionMetadata{}),
            message(&v1.ProcedureMetadata{}),
            message(&v1.PackageMetadata{}),
            message(&v1.PackageBodyMetadata{}),
            message(&v1.TaskMetadata{}),
            message(&v1.StreamMetadata{}),
            message(&v1.SpatialIndexConfig{}),
            message(&v1.TessellationConfig{}),
            message(&v1.GridLevel{}),
            message(&v1.BoundingBox{}),
            message(&v1.StorageConfig{}),
            message(&v1.DimensionalConfig{}),
            message(&v1.DimensionConstraint{}),
            message(&v1.IndexMetadata{}),
            message(&v1.IndexConstraintMetadata{}),
            message(&v1.ExtensionMetadata{}),
            message(&v1.ForeignKeyMetadata{}),
            message(&v1.DeleteInstanceRequest{}),
            message(&v1.UndeleteInstanceRequest{}),
            message(&v1.SyncInstanceRequest{}),
            message(&v1.SyncInstanceResponse{}),
            message(&v1.BatchSyncInstancesRequest{}),
            message(&v1.BatchSyncInstancesResponse{}),
            message(&v1.UpdateInstanceRequest{}),
            message(&v1.BatchUpdateInstancesRequest{}),
            message(&v1.BatchUpdateInstancesResponse{}),
            message(&v1.CreateInstanceRequest{}),
            message(&v1.PrepareSampleProjectInstanceRequest{}),
            message(&v1.ImportInstancesRequest{}),
            message(&v1.ImportInstancesResponse{}),
            message(&v1.InstanceImport{}),
            message(&v1.InstanceImportResult{}),
            message(&v1.InstanceImportFailure{}),
            message(&v1.NeonCredential{}),
            message(&v1.NeonBranchSource{}),
            message(&v1.DiscoverNeonBranchesRequest{}),message(&v1.DiscoverNeonBranchesResponse{}),
            message(&v1.NeonBranch{}),message(&v1.NeonDatabase{}),message(&v1.NeonProjectDiscoveryFailure{}),
            message(&v1.AddDataSourceRequest{}),
            message(&v1.RemoveDataSourceRequest{}),
            message(&v1.UpdateDataSourceRequest{}),
            message(&v1.ListInstanceDatabaseRequest{}),
            message(&v1.ListInstanceDatabaseResponse{}),
            message(&v1.GetInstanceRequest{}),
            message(&v1.Instance{}),
            message(&v1.ListInstancesRequest{}),
            message(&v1.ListInstancesResponse{}),
            message(&v1.SyncDatabases{}),
            message(&v1.GetReviewRunRequest{}),
            message(&v1.RunReviewRequest{}),
            message(&v1.RetryIssueApprovalRequest{}),
            message(&v1.ApproveIssueRequest{}), message(&v1.RejectIssueRequest{}), message(&v1.RequestIssueRequest{}),
            message(&v1.BatchUpdateIssuesStatusRequest{}), message(&v1.BatchUpdateIssuesStatusResponse{}),
            message(&v1.ReviewRun{}),
            message(&v1.UpdateIssueCommentRequest{}),
            message(&v1.CreateIssueCommentRequest{}),
            message(&v1.ListIssuesRequest{}),
            message(&v1.ListIssuesResponse{}),
            message(&v1.SearchIssuesRequest{}),
            message(&v1.SearchIssuesResponse{}),
            message(&v1.CreateIssueRequest{}),
            message(&v1.UpdateIssueRequest{}),
            message(&v1.GetIssueRequest{}),
            message(&v1.Issue{}),
            message(&v1.RoleGrant{}),
            message(&v1.GetIssueCommentRequest{}),
            message(&v1.ListIssueCommentsRequest{}),
            message(&v1.ListIssueCommentsResponse{}),
            message(&v1.StatementAnchor{}),
            message(&v1.Position{}),
            message(&v1.ListPlansRequest{}),message(&v1.ListPlansResponse{}),
            message(&v1.RunPlanChecksRequest{}),message(&v1.RunPlanChecksResponse{}),
            message(&v1.CancelPlanCheckRunRequest{}),message(&v1.CancelPlanCheckRunResponse{}),
            message(&v1.CreatePlanRequest{}),message(&v1.UpdatePlanRequest{}),
            message(&v1.GetPlanCheckRunRequest{}),message(&v1.PlanCheckRun{}),
            message(&v1.Advice{}),message(&v1.VCSUser{}),
            message(&v1.GetPlanRequest{}),message(&v1.Plan{}),
            message(&v1.Range{}),message(&v1.GetTaskRunLogRequest{}),message(&v1.TaskRunLog{}),message(&v1.TaskRunLogEntry{}),
            message(&v1.BatchRunTasksRequest{}),message(&v1.BatchRunTasksResponse{}),
            message(&v1.BatchSkipTasksRequest{}),message(&v1.BatchSkipTasksResponse{}),
            message(&v1.BatchCancelTaskRunsRequest{}),message(&v1.BatchCancelTaskRunsResponse{}),
            message(&v1.GetTaskRunSessionRequest{}),message(&v1.TaskRunSession{}),
            message(&v1.PreviewTaskRunRollbackRequest{}),message(&v1.PreviewTaskRunRollbackResponse{}),
            message(&v1.GetTaskRunRequest{}),message(&v1.ListTaskRunsRequest{}),message(&v1.ListTaskRunsResponse{}),message(&v1.TaskRun{}),
            message(&v1.CreateRolloutRequest{}),message(&v1.GetRolloutRequest{}),message(&v1.ListRolloutsRequest{}),message(&v1.ListRolloutsResponse{}),
            message(&v1.Rollout{}),message(&v1.Stage{}),message(&v1.Task{}),
            message(&v1.IssueComment{}),
            message(&v1.GetDatabaseRequest{}),
            message(&v1.BatchGetDatabasesRequest{}),
            message(&v1.BatchGetDatabasesResponse{}),
            message(&v1.Database{}),
            message(&v1.InstanceResource{}),
            message(&v1.DataSource{}),
            message(&v1.DataSourceExternalSecret{}),
            message(&v1.SASLConfig{}),
            message(&v1.KerberosConfig{}),
            message(&v1.GetDatabaseCatalogRequest{}),
            message(&v1.UpdateDatabaseCatalogRequest{}),
            message(&v1.DatabaseCatalog{}),
            message(&v1.SchemaCatalog{}),
            message(&v1.TableCatalog{}),
            message(&v1.ColumnCatalog{}),
            message(&v1.ObjectSchema{}),
            message(&v1.ListInstanceRolesRequest{}),
            message(&v1.ListInstanceRolesResponse{}),
            message(&v1.InstanceRole{}),
            message(&v1.ListChangelogsRequest{}),
            message(&v1.ListChangelogsResponse{}),
            message(&v1.GetChangelogRequest{}),
            message(&v1.Changelog{}),
            message(&v1.ListRevisionsRequest{}),
            message(&v1.ListRevisionsResponse{}),
            message(&v1.GetRevisionRequest{}),
            message(&v1.DeleteRevisionRequest{}),
            message(&v1.CreateRevisionRequest{}),
            message(&v1.BatchCreateRevisionsRequest{}),
            message(&v1.BatchCreateRevisionsResponse{}),
            message(&v1.Revision{}),
            message(&v1.ListReleasesRequest{}),
            message(&v1.ListReleaseCategoriesRequest{}),
            message(&v1.CheckReleaseRequest{}),
            message(&v1.CheckReleaseResponse{}),
            message(&v1.CreateReleaseRequest{}),
            message(&v1.GetReleaseRequest{}),
            message(&v1.UpdateReleaseRequest{}),
            message(&v1.DeleteReleaseRequest{}),
            message(&v1.UndeleteReleaseRequest{}),
            message(&v1.Release{}),
            message(&v1.ListReleasesResponse{}),
            message(&v1.ListReleaseCategoriesResponse{}),
            message(&v1.ListAccessGrantsRequest{}),
            message(&v1.CreateAccessGrantRequest{}),
            message(&v1.ActivateAccessGrantRequest{}),
            message(&v1.RevokeAccessGrantRequest{}),
            message(&v1.GetAccessGrantRequest{}),
            message(&v1.SearchMyAccessGrantsRequest{}),
            message(&v1.AccessGrant{}),
            message(&v1.ListAccessGrantsResponse{}),
            message(&v1.SearchMyAccessGrantsResponse{}),
            message(&v1.UploadLicenseRequest{}),
            message(&v1.GetSubscriptionRequest{}),
            message(&v1.ExportVCSProviderUsersRequest{}),
            message(&v1.Subscription{}),
            message(&v1.ExportVCSProviderUsersResponse{}),
            message(&v1.ListSettingsRequest{}),
            message(&v1.ListSettingsResponse{}),
            message(&v1.AIChatMessage{}),
            message(&v1.AIChatToolDefinition{}),
            message(&v1.AIChatToolCall{}),
            message(&v1.AIChatRequest{}),
            message(&v1.AIChatUsage{}),
            message(&v1.AIChatResponse{}),
            message(&v1.GetSettingRequest{}),
            message(&v1.UpdateSettingRequest{}),
            message(&v1.TestEmailSettingRequest{}),message(&v1.TestEmailSettingResponse{}),
            message(&v1.SettingValue{}),
            message(&v1.ExportSetting{}),
            message(&v1.SharePointSetting{}),
            message(&v1.AppIMSetting{}),
            message(&v1.SQLEditorThemeSetting{}),
            message(&v1.Announcement{}),
            message(&v1.WorkspaceApprovalSetting{}),
            message(&v1.DataClassificationSetting{}),
            message(&v1.SemanticTypeSetting{}),
            message(&v1.AISetting{}),
            message(&v1.EnvironmentSetting{}),
            message(&v1.EmailSetting{}),
            message(&v1.ApprovalFlow{}),
            message(&v1.ApprovalTemplate{}),
            message(&v1.Setting{}),
            message(&v1.GetPolicyRequest{}),
            message(&v1.ListPoliciesRequest{}),
            message(&v1.ListPoliciesResponse{}),
            message(&v1.Policy{}),
            message(&v1.TagPolicy{}),
            message(&v1.ReviewRulePolicy{}),
            message(&v1.ReviewAIPolicy{}),
            message(&v1.RolloutPolicy{}),
            message(&v1.QueryDataPolicy{}),
            message(&v1.MaskingExemptionPolicy{}),
            message(&v1.MaskingRulePolicy{}),
            message(&v1.Algorithm{}),
            message(&v1.Sheet{}), message(&v1.CreateSheetRequest{}), message(&v1.BatchCreateSheetsRequest{}), message(&v1.BatchCreateSheetsResponse{}), message(&v1.GetSheetRequest{}),
            message(&v1.Group{}), message(&v1.CreateGroupRequest{}), message(&v1.UpdateGroupRequest{}), message(&v1.DeleteGroupRequest{}), message(&v1.GroupMember{}), message(&v1.GetGroupRequest{}), message(&v1.ListGroupsRequest{}), message(&v1.ListGroupsResponse{}), message(&v1.BatchGetGroupsRequest{}), message(&v1.BatchGetGroupsResponse{}),
            message(&v1.ServiceAccount{}), message(&v1.GetServiceAccountRequest{}), message(&v1.ListServiceAccountsRequest{}), message(&v1.ListServiceAccountsResponse{}), message(&v1.CreateServiceAccountRequest{}), message(&v1.UpdateServiceAccountRequest{}), message(&v1.DeleteServiceAccountRequest{}), message(&v1.UndeleteServiceAccountRequest{}),
            message(&v1.WorkloadIdentity{}), message(&v1.WorkloadIdentityConfig{}), message(&v1.GetWorkloadIdentityRequest{}), message(&v1.ListWorkloadIdentitiesRequest{}), message(&v1.ListWorkloadIdentitiesResponse{}), message(&v1.CreateWorkloadIdentityRequest{}), message(&v1.UpdateWorkloadIdentityRequest{}), message(&v1.DeleteWorkloadIdentityRequest{}), message(&v1.UndeleteWorkloadIdentityRequest{}),
            message(&v1.ListRolesRequest{}), message(&v1.ListRolesResponse{}), message(&v1.GetRoleRequest{}), message(&v1.Role{}), message(&v1.CreateRoleRequest{}), message(&v1.UpdateRoleRequest{}), message(&v1.DeleteRoleRequest{}),
            message(&v1.DeleteWorkspaceRequest{}), message(&v1.LeaveWorkspaceRequest{}), message(&v1.RotateDirectorySyncTokenRequest{}), message(&v1.RotateDirectorySyncTokenResponse{}), message(&v1.UpdateWorkspaceRequest{}), message(&v1.GetWorkspaceRequest{}), message(&v1.ListWorkspacesRequest{}), message(&v1.ListWorkspacesResponse{}), message(&v1.Workspace{}),
            message(&v1.SwitchWorkspaceRequest{}),
            message(&v1.RequestPasswordResetRequest{}),message(&v1.SendEmailLoginCodeRequest{}),
            message(&v1.ResetPasswordRequest{}),
            message(&v1.ExchangeTokenRequest{}),message(&v1.ExchangeTokenResponse{}),
            message(&v1.SignupRequest{}),message(&v1.LoginRequest{}),message(&v1.LoginResponse{}),message(&v1.User{}),
            message(&v1.LogoutRequest{}),message(&v1.RefreshRequest{}),
            message(&v1.IdentityProviderContext{}),message(&v1.OAuth2IdentityProviderContext{}),
            message(&v1.OIDCIdentityProviderContext{}),
        },
        EnumType:[]*d.EnumDescriptorProto{protodesc.ToEnumDescriptorProto(v1.StatementType(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.ApprovalStatus(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.RiskLevel(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.IssueStatus(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.AIChatMessageRole(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.Vendor(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.DataSourceType(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.SyncStatus(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.PlanType(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.DatabaseChangeMode(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.VCSType(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.ChangelogView(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.DatabaseGroupView(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.ReviewRuleType(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.PolicyType(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.PolicyResourceType(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.Engine(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.ExportFormat(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.ExportDestination(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.WebhookType(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.State(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.IdentityProviderType(0).Descriptor()),protodesc.ToEnumDescriptorProto(v1.OAuth2AuthStyle(0).Descriptor())},
    }
    set := &d.FileDescriptorSet{File:[]*d.FileDescriptorProto{duration,timestamp,mask,protodesc.ToFileDescriptorProto(wrappers),protodesc.ToFileDescriptorProto(color),file}}
    // The validation detail uses the real buf.validate wire format and enums.
    seen := map[string]bool{}
    var visit func(protoreflect.FileDescriptor)
    visit = func(f protoreflect.FileDescriptor) {
        if seen[f.Path()] {return}
        seen[f.Path()]=true
        for i:=0;i<f.Imports().Len();i++ { visit(f.Imports().Get(i).FileDescriptor) }
        set.File=append(set.File,protodesc.ToFileDescriptorProto(f))
    }
    seen[duration.GetName()]=true
    seen[timestamp.GetName()]=true
    seen[mask.GetName()]=true
    visit(expr)
    visit(syntax)
    visit(statusFile)
    visit((&errdetails.ErrorInfo{}).ProtoReflect().Descriptor().ParentFile())
    visit((&validate.Violations{}).ProtoReflect().Descriptor().ParentFile())
    if _,err:=protodesc.NewFiles(set);err!=nil{panic(err)}
    data,err:=proto.MarshalOptions{Deterministic:true}.Marshal(set)
    if err!=nil{panic(err)}
    if err=os.WriteFile(os.Args[1],data,0644);err!=nil{panic(err)}
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--go', default='go')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    source = args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    target = Path('proto/auth-descriptors.bin')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root/'main.go').write_text(PROGRAM)
        (root/'go.mod').write_text(f'module auth-descriptors\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
        output = root/'auth.bin'
        subprocess.run([args.go,'run','-trimpath','-mod=mod','.',output],cwd=root,check=True)
        if args.check:
            assert target.read_bytes()==output.read_bytes(), 'auth descriptor drift'
        else:
            target.write_bytes(output.read_bytes())
    print('sha256', hashlib.sha256(target.read_bytes()).hexdigest())


if __name__=='__main__':
    main()
