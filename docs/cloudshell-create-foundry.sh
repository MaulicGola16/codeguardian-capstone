# Cloud Shell (Bash): create ONLY what the monitoring/observability demo needs: one Foundry
# (AI Services) resource with a gpt-4.1-mini deployment. No Cosmos DB, AI Search, embeddings
# or VM: the stack runs on the dev PC (in-memory history, RAG_TOP_K=0). Paste all lines.
# Prints no keys; the key is written into .env from the dev PC afterwards.
RG=Azure; AI=foundry-cg-maulic; MODEL=gpt-4.1-mini
for LOC in eastus eastus2 westus swedencentral; do
  az cognitiveservices account show -g $RG -n $AI -o none 2>/dev/null && break
  az cognitiveservices account create -g $RG -n $AI -l $LOC --kind AIServices --sku S0 \
    --custom-domain $AI --yes -o none && echo "created $AI in $LOC" && break
done
for CAP in 100 50 20 10; do
  az cognitiveservices account deployment create -g $RG -n $AI --deployment-name $MODEL \
    --model-name $MODEL --model-version 2025-04-14 --model-format OpenAI \
    --sku-name GlobalStandard --sku-capacity $CAP -o none 2>/dev/null && echo "$MODEL deployed, capacity $CAP" && break
done
az cognitiveservices account show -g $RG -n $AI --query "{name:name,location:location,state:properties.provisioningState,endpoint:properties.endpoint}" -o table
az cognitiveservices account deployment list -g $RG -n $AI --query "[].{name:name,sku:sku.name,capacity:sku.capacity,state:properties.provisioningState}" -o table
