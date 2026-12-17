# Cloud Shell (Bash): recreate the Azure services CodeGuardian needs (Cosmos DB, AI Search,
# Foundry with its two model deployments). Paste all lines. Prints no keys; resources that
# already exist are left as they are. Afterwards the keys are written into .env from the
# dev PC (az ... keys list), the RAG index is rebuilt (python -m rag.ingest) and .env is
# copied to the VM.
RG=Azure; LOC=eastus; SRCH=srch-codeguard-maulic; AI=Foundry-M; COSMOS=cosmos-maulic   # Foundry-M: endpoint https://foundry-m.openai.azure.com/openai/v1
az cosmosdb show -g $RG -n $COSMOS -o none 2>/dev/null || az cosmosdb create -g $RG -n $COSMOS --locations regionName=westus2 --capabilities EnableServerless -o none
az search service show -g $RG -n $SRCH -o none 2>/dev/null || az search service create -g $RG -n $SRCH -l $LOC --sku free -o none
az cognitiveservices account show -g $RG -n $AI -o none 2>/dev/null || az cognitiveservices account create -g $RG -n $AI -l $LOC --kind AIServices --sku S0 --custom-domain foundry-m --yes -o none
az cognitiveservices account deployment create -g $RG -n $AI --deployment-name gpt-4.1-mini --model-name gpt-4.1-mini --model-version 2025-04-14 --model-format OpenAI --sku-name GlobalStandard --sku-capacity 100 -o none
# Embeddings: text-embedding-3-large (the app requests 1536 dimensions, so it fits the index); small quota in eastus is used up.
for S in Standard GlobalStandard DataZoneStandard; do az cognitiveservices account deployment create -g $RG -n $AI --deployment-name text-embedding-3-large --model-name text-embedding-3-large --model-version 1 --model-format OpenAI --sku-name $S --sku-capacity 20 -o none 2>/dev/null && echo "embeddings on $S" && break; done
az cosmosdb show -g $RG -n $COSMOS --query "{name:name,state:provisioningState}" -o table
az search service show -g $RG -n $SRCH --query "{name:name,state:provisioningState,sku:sku.name}" -o table
az cognitiveservices account deployment list -g $RG -n $AI --query "[].{name:name,sku:sku.name,state:properties.provisioningState}" -o table
