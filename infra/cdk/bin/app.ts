import { App } from "aws-cdk-lib";
import { loadConfig } from "../lib/config.js";
import { ShieldStack } from "../lib/shield-stack.js";

const app = new App();
const config = loadConfig(app.node.tryGetContext("shield"));
new ShieldStack(app, `${config.namePrefix}-${config.environment}`, {
  config,
  // The account and Region come from the CLI environment when you deploy; synth works without them.
  env: process.env.CDK_DEFAULT_ACCOUNT && process.env.CDK_DEFAULT_REGION ? { account: process.env.CDK_DEFAULT_ACCOUNT, region: process.env.CDK_DEFAULT_REGION } : undefined,
});
app.synth();
