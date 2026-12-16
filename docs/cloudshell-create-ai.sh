RG=Azure; LOC=eastus; SRCH=srch-codeguard-maulic; AI=foundry-maulic
az search service show -g $RG -n $SRCH -o none 2>/dev/null || az search service create -g $RG -n $SRCH -l $LOC --sku free -o none
az cognitiveservices account show -g $RG -n $AI -o none 2>/dev/null || az cognitiveservices account create -g $RG -n $AI -l $LOC --kind AIServices --sku S0 --custom-domain $AI --yes -o none
az cognitiveservices account deployment create -g $RG -n $AI --deployment-name gpt-4.1-mini --model-name gpt-4.1-mini --model-version 2025-04-14 --model-format OpenAI --sku-name GlobalStandard --sku-capacity 100 -o none
az cognitiveservices account deployment create -g $RG -n $AI --deployment-name text-embedding-3-small --model-name text-embedding-3-small --model-version 1 --model-format OpenAI --sku-name GlobalStandard --sku-capacity 50 -o none
az search service show -g $RG -n $SRCH --query "{name:name,state:provisioningState,sku:sku.name}" -o table
az cognitiveservices account deployment list -g $RG -n $AI --query "[].{name:name,state:properties.provisioningState}" -o table
