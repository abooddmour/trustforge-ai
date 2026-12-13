# Azure setup for M4/M5 (run by the owner in Azure Cloud Shell, bash)

Source: Microsoft Learn "Quickstart: create Foundry resources" (checked 2026-12-13). Commands are from that page; model/version availability varies by region, so adjust if `DeploymentModelNotSupported`. **Costs are not verified here**: check the Foundry model pricing page before deploying. Pay-per-token, our eval set is small.

```bash
RG=trustforge-rg; RES=trustforge-res-$RANDOM; PRJ=trustforge-proj; LOC=eastus
az group create --name $RG --location $LOC
az cognitiveservices account create --name $RES --resource-group $RG --kind AIServices --sku S0 \
  --location $LOC --custom-domain $RES --assign-identity --allow-project-management true
az cognitiveservices account project create --name $RES --resource-group $RG --project-name $PRJ --location $LOC
az cognitiveservices account deployment create --name $RES --resource-group $RG --deployment-name gpt-5-mini \
  --model-name gpt-5-mini --model-version "2025-08-07" --model-format OpenAI --sku-capacity 10 --sku-name GlobalStandard
az cognitiveservices account project show --name $RES --resource-group $RG --project-name $PRJ \
  --query 'properties.endpoints."AI Foundry API"' --output tsv     # <- the endpoint (not a secret)
```
Then: Portal -> Cost Management -> Budgets -> create a $20 budget alert on the resource group.
Application Insights for traces is connected from the Foundry portal (project -> Tracing).
Clean up everything at the end: `az group delete --name trustforge-rg --yes --no-wait`.

No keys are used: auth is `DefaultAzureCredential` (Entra ID). Never paste keys or tokens into chat or the repo.
