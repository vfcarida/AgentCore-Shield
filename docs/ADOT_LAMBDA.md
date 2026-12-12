# ADOT tracing for the Lambda functions

All six Lambda functions (the two Gateway interceptors, the MCP tools, the two human-approval functions and the registry publisher) can run with the AWS Distro for OpenTelemetry (ADOT) Lambda layer. The layer is off by default. Both stacks (`infra/terraform/modules/lambdas` and `modules/lambda-function`, `infra/cdk/lib/lambdas.ts` and `lib/lambda-function.ts`) take the layer ARN as a setting and add the same configuration.

**Status.** The configuration is tested offline (Terraform mock providers and CDK template tests). It has not been deployed, and nobody has measured the start-up cost yet. The layer adds time to every cold start of a function that sits in the path of each tool call, so measure before you leave it on.

## Turn it on

1. Find the current ADOT layer ARN for Python. The ARN is per Region, per architecture and per version, and the versions change, so the repository does not hard-code one. The layer is published by account `901920570463` and is named `aws-otel-python-<amd64|arm64>-ver-<major>-<minor>-<patch>`. The release notes of the ADOT Lambda layers 0.48.0 (checked on 2026-12-12) list `aws-otel-python-<amd64|arm64>-ver-1-32-0`, which carries OpenTelemetry Python 1.32.0 and ADOT Collector 0.48.0, in both architectures for the main commercial Regions ([release notes](https://aws-otel.github.io/docs/ReleaseBlogs/aws-distro-for-opentelemetry-lambda-layer-v0.48.0/)). The number after the last colon of the ARN is the layer version, and the notes do not give it. Read it with your credentials:

   ```bash
   aws lambda list-layer-versions --region us-east-1 --layer-name arn:aws:lambda:us-east-1:901920570463:layer:aws-otel-python-arm64-ver-1-32-0 --query 'LayerVersions[0].LayerVersionArn' --output text
   ```

   In the layer name, use `arm64` for the default build and `amd64` (not `x86_64`) when you build with `--arch x86_64`.
2. Build the packages for the same architecture as the layer: `uv run python scripts/build_lambdas.py --arch arm64` (or `x86_64`).
3. Set it:

| | Terraform | CDK (`-c shield=...`) |
|---|---|---|
| Create the functions | `create_lambdas`, `create_hitl`, `create_mcp_tools`, `create_registry_publisher` = `true` | `createLambdas`, `createHitl`, `createMcpTools`, `createRegistryPublisher` = `true` |
| Layer | `adot_layer_arn = "arn:aws:lambda:...:layer:...:<version>"` | `"adotLayerArn": "arn:aws:lambda:...:layer:...:<version>"` |
| Architecture | `lambda_architecture = "arm64"` | `"lambdaArchitecture": "arm64"` |
| Sampling | `adot_sampling_ratio = 0.25` | `"adotSamplingRatio": 0.25` |

With a layer set, each function gets:

| Setting | Value | Why |
|---|---|---|
| Layer | the ARN you gave | The layer holds the OpenTelemetry Python instrumentation and a collector. |
| `AWS_LAMBDA_EXEC_WRAPPER` | `/opt/otel-instrument` | Starts the instrumentation before the handler. |
| `OTEL_SERVICE_NAME` | the function name | One service per function in the X-Ray service map. |
| `OTEL_PROPAGATORS` | `tracecontext,baggage,xray` | Joins the trace of the caller and passes the context on. |
| `OTEL_TRACES_SAMPLER` and `_ARG` | `parentbased_traceidratio` and your ratio | Follows the caller's decision, and samples a share of new traces. |
| `OTEL_METRICS_EXPORTER`, `OTEL_LOGS_EXPORTER` | `none` | Only traces are exported. |
| Lambda tracing mode | `Active` | The layer's collector sends spans to X-Ray, so the role needs `xray:PutTraceSegments` and `xray:PutTelemetryRecords` (listed in `docs/adr/0001-wildcard-resources.md`). |

`OTEL_TRACES_EXPORTER` is deliberately not set. `xray` is not a valid value for it: the layer sends traces to its own collector over OTLP, and the collector sends them to X-Ray. Setting the wrapper without the layer would stop the function from starting, so the stacks add the wrapper only when a layer is given.

## What is traced, and what must stay out of spans

The layer instruments `boto3` and `botocore`, so the calls to SSM, S3, DynamoDB, SNS and Bedrock (the Titan embedding) appear as spans with the service, operation and duration. It does not record request or response bodies. The interceptors see tool arguments and responses, which can hold personal data or secrets, so do not add span attributes or events from them. Log identifiers and hashes instead (steering `00-zero-trust-core`).

Manual spans (the Cedar decision, the drift score) are not added. They would need code in the interceptors, and each attribute has to pass the rule above.

## Measure the cold start

Do this in a development account, with the same memory size and architecture you will use.

1. Deploy twice, once without the layer and once with it. Use the same package.
2. Force cold starts: change an environment variable or publish a new version between runs. For each variant, send the same request about 30 times, spaced out so the previous environment is gone.
3. Read the start-up time from the Lambda `REPORT` lines. In CloudWatch Logs Insights, on the function's log group:

```
filter @type = "REPORT" and ispresent(@initDuration)
| stats count() as cold_starts, avg(@initDuration) as avg_init_ms,
        pct(@initDuration, 95) as p95_init_ms, pct(@duration, 95) as p95_duration_ms
```

4. Compare `p95_init_ms` and `p95_duration_ms` between the two variants. Also compare warm invocations (`@type = "REPORT" and not ispresent(@initDuration)`), because the layer's collector can add time to every call.
5. Try more memory (`memory_size_mb` in Terraform, `memorySizeMb` in CDK). More memory also means more CPU, which shortens the start-up.

Decide the limit before you measure. The interceptors run on every tool call, and the Gateway waits for them, so what matters is the added time at p95 and p99 of the whole call, not the average. If the added time is too high, lower the sampling ratio (this does not shorten the start-up, which the wrapper causes), keep the layer off in the path of the request interceptor and trace only the response interceptor, or use Lambda active tracing alone, which needs no layer and gives the service map without span detail.

## Not covered

- No trace has been checked in the X-Ray console, and no service map has been compared with the architecture.
