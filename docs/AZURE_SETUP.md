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

## Step 2: create (only after the owner's explicit yes)
```bash
# trial quota for gpt-5-mini is 0; gpt-4.1-mini GlobalStandard had 200 in eastus (owner's check 2026-12-14)
VER=$(az cognitiveservices model list -l eastus --query "[?model.name=='gpt-4.1-mini'].model.version | [0]" -o tsv); echo $VER
RG=trustforge-rg; RES=trustforge-res-$RANDOM; PRJ=trustforge-proj; LOC=eastus
az group create --name $RG --location $LOC
az cognitiveservices account create --name $RES --resource-group $RG --kind AIServices --sku S0 \
  --location $LOC --custom-domain $RES --assign-identity --allow-project-management true
az cognitiveservices account project create --name $RES --resource-group $RG --project-name $PRJ --location $LOC
az cognitiveservices account deployment create --name $RES --resource-group $RG --deployment-name gpt-41-mini \
  --model-name gpt-4.1-mini --model-version "$VER" --model-format OpenAI --sku-capacity 10 --sku-name GlobalStandard   # never a *Provisioned* SKU
az cognitiveservices account project show --name $RES --resource-group $RG --project-name $PRJ \
  --query 'properties.endpoints."AI Foundry API"' --output tsv     # <- the endpoint (not a secret)
```
Then: Portal -> Cost Management -> Budgets -> create a $20 budget alert on the resource group.
Application Insights for traces is connected from the Foundry portal (project -> Tracing).
Clean up everything at the end: `az group delete --name trustforge-rg --yes --no-wait`.

No keys are used: auth is `DefaultAzureCredential` (Entra ID). Never paste keys or tokens into chat or the repo.
