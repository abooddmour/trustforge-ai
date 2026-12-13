# Azure setup for M4/M5 (run by the owner in Azure Cloud Shell, bash)

Source: Microsoft Learn "Quickstart: create Foundry resources" (checked 2026-12-13). Commands are from that page; model/version availability varies by region, so adjust if `DeploymentModelNotSupported`. **Costs are not verified here**: check the Foundry model pricing page before deploying. Pay-per-token, our eval set is small.

## Step 0: read-only look (Bash mode in Cloud Shell)
```bash
az account show --query "{name:name,state:state}" -o table
az group list -o table
az cognitiveservices account list -o table
```

## Step 1: free-trial caveat (verify BEFORE creating anything)
Microsoft states that on a free trial, services are **disabled** when credit runs out or after 30 days, and you must *upgrade* to continue (learn.microsoft.com/azure/cost-management-billing/manage/avoid-charges-free-account). Never upgrade (project rule: free only).
Microsoft Q&A moderators (community answers, not official docs) report that trial subscriptions often have **0 TPM quota** for OpenAI models and limited model/region availability. So before deploying, check Foundry portal -> Management -> Quota for a non-zero quota in the target region. If quota is 0, **stop**: do not upgrade; fall back to a model available for the trial, or the offline mode documented in the README.

## Step 2: create (only after the owner's explicit yes; approved 2026-12-14 for gpt-4.1-mini GlobalStandard, capacity 10, eastus)
Run in Cloud Shell (Bash). Each step runs only if the previous succeeded (`&&`); stop and report the first error verbatim.
```bash
RG=trustforge-rg; RES=trustforge-res-$RANDOM; PRJ=trustforge-proj; LOC=eastus
VER=$(az cognitiveservices model list -l $LOC --query "[?model.name=='gpt-4.1-mini'].model.version | [0]" -o tsv); echo "model version: $VER"
test -n "$VER" && az group create --name $RG --location $LOC -o table && \
az cognitiveservices account create --name $RES --resource-group $RG --kind AIServices --sku S0 --location $LOC --custom-domain $RES --assign-identity --allow-project-management true -o table && \
az cognitiveservices account project create --name $RES --resource-group $RG --project-name $PRJ --location $LOC -o table && \
az cognitiveservices account deployment create --name $RES --resource-group $RG --deployment-name gpt-41-mini --model-name gpt-4.1-mini --model-version "$VER" --model-format OpenAI --sku-capacity 10 --sku-name GlobalStandard -o table && \
echo "ENDPOINT:" && az cognitiveservices account project show --name $RES --resource-group $RG --project-name $PRJ --query 'properties.endpoints."AI Foundry API"' -o tsv
```
Creates exactly: resource group `trustforge-rg`, one AIServices (S0) Foundry resource, one project, one deployment `gpt-41-mini`. Never use a *Provisioned* SKU.

## Step 3: budget alert (portal, manual)
Portal -> Cost Management -> Budgets -> Add: scope the subscription, amount $20, alert at 80% to your email. (The CLI budget command has no alert recipients, so this is done by hand. Not verified that budgets are offered on trial subscriptions; if not, check Cost analysis manually.)

## Step 4: clean up at the end
`az group delete --name trustforge-rg --yes --no-wait`

No keys are used: auth is `DefaultAzureCredential` (Entra ID). Never paste keys or tokens into chat or the repo.
