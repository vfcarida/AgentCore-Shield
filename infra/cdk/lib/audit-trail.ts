// Audit trail (docs/AUDIT_LOGGING.md): a CloudTrail trail for the Bedrock and AgentCore calls of this account and
// Region, delivered to an S3 bucket that Object Lock protects, encrypted with a key of its own and signed with log
// file validation. The key is separate from the data key so that who can read the data is not who can read the audit.
// Mirrors infra/terraform/modules/audit-trail.
//
// What this does not record: the logs of the Lambda functions and the Gateway (CloudWatch Logs has no immutability, and
// these logs are not copied here), and the policy decisions that the engine does not send to CloudTrail.
import { Stack, aws_cloudtrail as cloudtrail, aws_kms as kms, aws_s3 as s3 } from "aws-cdk-lib";
import { Construct } from "constructs";

export const OBJECT_LOCK_MODES = ["GOVERNANCE", "COMPLIANCE"] as const;
export const DEFAULT_DATA_EVENT_RESOURCE_TYPES: readonly string[] = [
  "AWS::BedrockAgentCore::Gateway",
  "AWS::BedrockAgentCore::Memory",
  "AWS::BedrockAgentCore::Runtime",
  "AWS::BedrockAgentCore::PolicyEngine",
  "AWS::Bedrock::Guardrail",
  "AWS::Bedrock::Model",
];
const RESOURCE_TYPE = /^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$/;

export interface AuditTrailProps {
  readonly namePrefix: string;
  /** Days that Object Lock keeps every log file. Default 90. */
  readonly retentionDays?: number;
  /** GOVERNANCE (default) can be bypassed by the principals in bypassPrincipalArns. COMPLIANCE cannot be undone by anyone, not even root. */
  readonly objectLockMode?: (typeof OBJECT_LOCK_MODES)[number];
  /** Principals that may use s3:BypassGovernanceRetention. Empty means nobody. Only matters with GOVERNANCE. */
  readonly bypassPrincipalArns?: readonly string[];
  /** Days after which files are deleted. Default retentionDays. Cannot be shorter. */
  readonly expireAfterDays?: number;
  readonly includeManagementEvents?: boolean;
  /** CloudTrail data event resource types (resources.type). Empty records none. */
  readonly dataEventResourceTypes?: readonly string[];
  readonly isMultiRegionTrail?: boolean;
  readonly keyDeletionWindowDays?: number;
}

export class AuditTrail extends Construct {
  readonly bucket: s3.CfnBucket;
  readonly key: kms.CfnKey;
  readonly trail: cloudtrail.CfnTrail;

  constructor(scope: Construct, id: string, props: AuditTrailProps) {
    super(scope, id);
    const { account, region, partition } = Stack.of(this);
    const retention = props.retentionDays ?? 90;
    const mode = props.objectLockMode ?? "GOVERNANCE";
    const bypass = props.bypassPrincipalArns ?? [];
    const expire = props.expireAfterDays ?? retention;
    const management = props.includeManagementEvents ?? true;
    const dataTypes = props.dataEventResourceTypes ?? DEFAULT_DATA_EVENT_RESOURCE_TYPES;
    if (!Number.isInteger(retention) || retention < 1 || retention > 3650) throw new Error("retentionDays must be a whole number from 1 to 3650.");
    if (!OBJECT_LOCK_MODES.includes(mode)) throw new Error("objectLockMode must be GOVERNANCE or COMPLIANCE.");
    if (expire < retention) throw new Error("expireAfterDays cannot be shorter than retentionDays: a locked file cannot be deleted before its date.");
    if (dataTypes.some((t) => !RESOURCE_TYPE.test(t))) throw new Error("Each data event resource type looks like AWS::Service::Resource.");
    if (!management && dataTypes.length === 0) throw new Error("Record management events, data events, or both: a trail with no event selector records nothing.");

    const prefix = props.namePrefix;
    const bucketName = `${prefix}-audit-${account}-${region}`;
    const trailName = `${prefix}-audit`;
    // Built from the name, so the bucket and key policies can name the one trail that may write without a cycle.
    const trailArn = `arn:${partition}:cloudtrail:${region}:${account}:trail/${trailName}`;

    this.key = new kms.CfnKey(this, "Key", {
      description: `${prefix} audit trail`,
      keyUsage: "ENCRYPT_DECRYPT",
      enableKeyRotation: true,
      rotationPeriodInDays: 365,
      pendingWindowInDays: props.keyDeletionWindowDays ?? 30,
      keyPolicy: {
        Version: "2012-10-17",
        Statement: [
          // Standard KMS root statement: lets IAM policies in this account grant use of the key. In a key policy `*`
          // means this key. See docs/adr/0001-wildcard-resources.md.
          { Sid: "AccountRootAdministers", Effect: "Allow", Principal: { AWS: `arn:${partition}:iam::${account}:root` }, Action: "kms:*", Resource: "*" },
          // CloudTrail encrypts the log files and the digests, for this trail only.
          {
            Sid: "CloudTrailEncrypts", Effect: "Allow", Principal: { Service: "cloudtrail.amazonaws.com" },
            Action: ["kms:GenerateDataKey*", "kms:DescribeKey"], Resource: "*",
            Condition: {
              StringEquals: { "aws:SourceArn": trailArn },
              StringLike: { "kms:EncryptionContext:aws:cloudtrail:arn": `arn:${partition}:cloudtrail:*:${account}:trail/*` },
            },
          },
        ],
      },
    });
    new kms.CfnAlias(this, "KeyAlias", { aliasName: `alias/${prefix}-audit`, targetKeyId: this.key.ref });

    const bucketArn = `arn:${partition}:s3:::${bucketName}`;
    this.bucket = new s3.CfnBucket(this, "Bucket", {
      bucketName,
      objectLockEnabled: true,
      objectLockConfiguration: { objectLockEnabled: "Enabled", rule: { defaultRetention: { mode, days: retention } } },
      versioningConfiguration: { status: "Enabled" },
      ownershipControls: { rules: [{ objectOwnership: "BucketOwnerEnforced" }] },
      publicAccessBlockConfiguration: { blockPublicAcls: true, blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true },
      bucketEncryption: {
        serverSideEncryptionConfiguration: [{ bucketKeyEnabled: true, serverSideEncryptionByDefault: { sseAlgorithm: "aws:kms", kmsMasterKeyId: this.key.attrArn } }],
      },
      lifecycleConfiguration: {
        rules: [
          {
            id: "expire-after-retention", status: "Enabled",
            expirationInDays: expire,
            noncurrentVersionExpiration: { noncurrentDays: expire },
            abortIncompleteMultipartUpload: { daysAfterInitiation: 7 },
          },
          { id: "remove-expired-delete-markers", status: "Enabled", expiredObjectDeleteMarker: true },
        ],
      },
    });
    // A bucket that holds locked files cannot be emptied: deleting the stack fails until the locks expire (as in Terraform).

    const bucketPolicy = new s3.CfnBucketPolicy(this, "BucketPolicy", {
      bucket: this.bucket.ref,
      policyDocument: {
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "DenyInsecureTransport", Effect: "Deny", Principal: "*", Action: "s3:*", Resource: [bucketArn, `${bucketArn}/*`],
            Condition: { Bool: { "aws:SecureTransport": "false" } },
          },
          // Deleting before the retention date needs this permission with GOVERNANCE. Nobody has it unless named.
          {
            Sid: "DenyBypassOfRetention", Effect: "Deny", Principal: "*", Action: "s3:BypassGovernanceRetention", Resource: `${bucketArn}/*`,
            ...(bypass.length > 0 ? { Condition: { ArnNotLike: { "aws:PrincipalArn": [...bypass] } } } : {}),
          },
          {
            Sid: "CloudTrailChecksTheBucket", Effect: "Allow", Principal: { Service: "cloudtrail.amazonaws.com" }, Action: "s3:GetBucketAcl", Resource: bucketArn,
            Condition: { StringEquals: { "aws:SourceArn": trailArn } },
          },
          {
            Sid: "CloudTrailWritesTheLogs", Effect: "Allow", Principal: { Service: "cloudtrail.amazonaws.com" }, Action: "s3:PutObject", Resource: `${bucketArn}/AWSLogs/${account}/*`,
            Condition: { StringEquals: { "aws:SourceArn": trailArn, "s3:x-amz-acl": "bucket-owner-full-control" } },
          },
        ],
      },
    });

    this.trail = new cloudtrail.CfnTrail(this, "Trail", {
      trailName,
      s3BucketName: this.bucket.ref,
      kmsKeyId: this.key.attrArn,
      isLogging: true,
      enableLogFileValidation: true,
      isMultiRegionTrail: props.isMultiRegionTrail ?? false,
      includeGlobalServiceEvents: management,
      advancedEventSelectors: [
        ...(management ? [{ name: "Management events", fieldSelectors: [{ field: "eventCategory", equalTo: ["Management"] }] }] : []),
        ...(dataTypes.length > 0
          ? [{ name: "Bedrock and AgentCore data events", fieldSelectors: [{ field: "eventCategory", equalTo: ["Data"] }, { field: "resources.type", equalTo: [...dataTypes] }] }]
          : []),
      ],
    });
    this.trail.addDependency(bucketPolicy);
  }
}
