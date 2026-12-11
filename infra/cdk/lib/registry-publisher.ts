// The registry publisher (tools/registry-publisher): reads the approved records of the Agent Registry, signs the manifest
// with a KMS key and writes it to a private bucket (optionally behind CloudFront). The schedule lives in registry-obs.
// Mirrors infra/terraform/modules/registry-publisher.
//
// The function holds the Consumer persona's read actions only (personas.json), so it cannot create or approve a record.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Stack, aws_s3 as s3 } from "aws-cdk-lib";
import { Construct } from "constructs";
import { type FunctionSettings, LambdaFunction, readBuild } from "./lambda-function.js";
import { PERSONAS_FILE } from "./registry-obs.js";

export interface RegistryPublisherProps extends FunctionSettings {
  readonly namePrefix: string;
  readonly packageDir: string;
  readonly kmsKeyArn: string;
  readonly registryId: string;
  /** The publisher gets the Consumer persona's read actions on this registry and nothing else. */
  readonly registryArn: string;
  /** Asymmetric ECC_NIST_P256 KMS key that signs the Agent Cards (kms:Sign only; the key never leaves KMS). */
  readonly cardSigningKeyArn: string;
  /** Key ID written in the signed manifest header. */
  readonly manifestKid: string;
  readonly manifestPrefix?: string;
  readonly minRecords?: number;
  readonly maxDropFraction?: number;
  /** CloudFront distribution in front of the bucket. Undefined means no CDN: no invalidation, no OAC bucket policy. */
  readonly cloudfrontDistributionId?: string;
  readonly timeoutSeconds?: number;
  readonly personasFile?: string;
}

export class RegistryPublisher extends Construct {
  readonly bucket: s3.CfnBucket;
  readonly function: LambdaFunction;

  constructor(scope: Construct, id: string, props: RegistryPublisherProps) {
    super(scope, id);
    const { account, region, partition } = Stack.of(this);
    const prefix = props.manifestPrefix ?? "manifests";
    const dropFraction = props.maxDropFraction ?? 0.5;
    if (props.manifestKid.trim() === "") throw new Error("manifestKid must not be empty. The publisher refuses to start without it.");
    if (dropFraction < 0 || dropFraction > 1) throw new Error("maxDropFraction must be from 0 to 1.");
    const build = readBuild(props.packageDir, props.architecture ?? "arm64");
    const entry = build.functions["registry-publisher"];
    if (!entry) throw new Error("manifest.json has no function registry-publisher.");
    const consumer = (JSON.parse(readFileSync(props.personasFile ?? PERSONAS_FILE, "utf-8")) as { personas: Record<string, { allow: string[] }> }).personas["Consumer"];
    if (!consumer) throw new Error("personas.json has no entry for Consumer.");
    const cdnArn = props.cloudfrontDistributionId === undefined ? undefined : `arn:${partition}:cloudfront::${account}:distribution/${props.cloudfrontDistributionId}`;

    // ---- manifest bucket ----------------------------------------------------------------------------
    this.bucket = new s3.CfnBucket(this, "Manifests", {
      bucketName: `${props.namePrefix}-registry-manifests-${account}-${region}`,
      publicAccessBlockConfiguration: { blockPublicAcls: true, blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true },
      ownershipControls: { rules: [{ objectOwnership: "BucketOwnerEnforced" }] },
      versioningConfiguration: { status: "Enabled" },
      bucketEncryption: {
        serverSideEncryptionConfiguration: [{ bucketKeyEnabled: true, serverSideEncryptionByDefault: { sseAlgorithm: "aws:kms", kmsMasterKeyId: props.kmsKeyArn } }],
      },
    });
    const bucketArn = this.bucket.attrArn;
    new s3.CfnBucketPolicy(this, "ManifestsPolicy", {
      bucket: this.bucket.ref,
      policyDocument: {
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "DenyInsecureTransport", Effect: "Deny", Principal: "*", Action: "s3:*", Resource: [bucketArn, `${bucketArn}/*`],
            Condition: { Bool: { "aws:SecureTransport": "false" } },
          },
          // CloudFront reads through an origin access control, scoped to this one distribution.
          ...(cdnArn
            ? [{
                Sid: "AllowCloudFrontRead", Effect: "Allow", Principal: { Service: "cloudfront.amazonaws.com" }, Action: "s3:GetObject",
                Resource: `${bucketArn}/${prefix}/*`, Condition: { StringEquals: { "aws:SourceArn": cdnArn } },
              }]
            : []),
        ],
      },
    });

    // ---- the function ---------------------------------------------------------------------------------
    this.function = new LambdaFunction(this, "Function", {
      ...props,
      name: `${props.namePrefix}-registry-publisher`,
      description: "Publishes the signed manifest of the approved Agent Registry records.",
      packageFile: join(props.packageDir, entry.file),
      handler: entry.handler,
      timeoutSeconds: props.timeoutSeconds ?? 60,
      environment: {
        REGISTRY_ID: props.registryId,
        MANIFEST_BUCKET: this.bucket.ref,
        MANIFEST_PREFIX: prefix,
        CARD_KMS_KEY_ID: props.cardSigningKeyArn,
        MANIFEST_KID: props.manifestKid,
        S3_KMS_KEY_ID: props.kmsKeyArn,
        MIN_RECORDS: String(props.minRecords ?? 1),
        MAX_DROP_FRACTION: String(dropFraction),
        ...(props.cloudfrontDistributionId !== undefined ? { CLOUDFRONT_DISTRIBUTION_ID: props.cloudfrontDistributionId } : {}),
      },
      rolePolicies: {
        publisher: {
          Version: "2012-10-17",
          Statement: [
            { Sid: "ReadApprovedRecords", Effect: "Allow", Action: consumer.allow, Resource: [props.registryArn, `${props.registryArn}/record/*`] },
            { Sid: "ReadAndWriteManifests", Effect: "Allow", Action: ["s3:GetObject", "s3:PutObject"], Resource: `${bucketArn}/${prefix}/*` },
            { Sid: "SignCards", Effect: "Allow", Action: ["kms:Sign", "kms:GetPublicKey"], Resource: props.cardSigningKeyArn },
            {
              Sid: "UseBucketKey", Effect: "Allow", Action: ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"], Resource: props.kmsKeyArn,
              Condition: { StringEquals: { "kms:ViaService": `s3.${region}.amazonaws.com` } },
            },
            ...(cdnArn ? [{ Sid: "InvalidateCache", Effect: "Allow", Action: ["cloudfront:CreateInvalidation"], Resource: cdnArn }] : []),
          ],
        },
      },
    });
  }

  get functionArn(): string {
    return this.function.function.functionArn;
  }
}
