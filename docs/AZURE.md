# Deploy the console to Azure

The container runs the console and the API. Windows and Linux agents stay native programs and enroll against the console URL. This file does not create any Azure resource by itself.

## What gets created

`infra/main.bicep` creates, in one resource group:

- Azure Container Apps environment and one console app, with HTTPS when the ingress is public
- Azure Container Registry, with the admin user off
- Azure Database for PostgreSQL Flexible Server (Burstable B1ms, 32 GB, version 16) and a database named `usbcontrol`
- Key Vault for the session secret, the database password, and the Entra and Active Directory values
- A user-assigned managed identity that can pull the image and read those secrets
- Log Analytics
- An Azure Files share mounted at `/var/lib/usb-control` so the agent certificate authority survives a restart

The first deploy can use a placeholder image. The workflow then builds `usb-control` and points the app at it. One replica stays running so the in-memory rate limits and the certificate files are not split across copies.

`customerName` labels a dedicated instance. To put that instance in a client's tenant, sign in to that tenant and deploy the same file into a subscription the client owns. Key Vault uses the tenant of the subscription you deploy into.

## One-time Entra setup for GitHub

1. In the tenant that owns the subscription, create an app registration for the deployment (this is separate from the console's sign-in app in [ENTRA.md](ENTRA.md)).
2. On that app, add one federated credential. The subject is `repo:<owner>/<repo>:environment:azure`. The workflow deploys only from `refs/heads/main` and uses the GitHub environment named `azure`.
3. The audience is `api://AzureADTokenExchange`. The issuer is `https://token.actions.githubusercontent.com`.
4. Grant that app **Contributor** on the resource group, and **User Access Administrator** on that resource group only, so it can create the identity's role assignments. Do not grant subscription Owner. The account that runs the deployment also needs **Key Vault Secrets Officer** on that resource group, because writing a secret is a data-plane action and Owner does not include it.
5. In the GitHub repository, add variables (these are identifiers, not secrets): `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP`, `AZURE_LOCATION`, `CUSTOMER_NAME`, and optional `NETWORK_MODE` (`public` or `private`).
6. Add secrets `POSTGRES_ADMIN_PASSWORD` and `USBC_SESSION_SECRET`. Those are the database password and the console session secret. They are not an Azure client secret. The workflow login does not use a client secret.
7. Optional secrets, set when you have them: `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`, `ENTRA_TENANT_ID`, `ENTRA_REDIRECT_URI`, `AD_LDAPS_URL`, `AD_BIND_DN`, `AD_BIND_PASSWORD`. If they are empty, add them later in Key Vault and run the workflow again.

## Deploy

From a machine that is already signed in to the right tenant:

```bash
az login --tenant CLIENT_TENANT_ID
az account set --subscription CLIENT_SUBSCRIPTION_ID
scripts/deploy-azure.sh --customer contoso --resource-group usb-control-contoso --location eastus
```

A later run reuses the password and session secret already stored in Key Vault. If you pass `POSTGRES_ADMIN_PASSWORD` yourself, use the same value as the first run.

Build and publish the image after the registry exists:

```bash
az acr login --name ACR_NAME
docker build -t ACR_NAME.azurecr.io/usb-control:1 .
docker push ACR_NAME.azurecr.io/usb-control:1
scripts/deploy-azure.sh --customer contoso --resource-group usb-control-contoso --image ACR_NAME.azurecr.io/usb-control:1
```

`.github/workflows/azure.yml` runs the tests on every pull request. A push to `refs/heads/main` logs in with the federated credential, deploys the stack, pushes the image, and updates the container apps. The registry stays reachable by GitHub-hosted runners. Admin login on the registry is off. The app pulls with its managed identity.

The Deploy to Azure button needs the compiled template at a public URL. This repository is private, so replace the placeholder with the raw URL of `infra/azuredeploy.json` after you publish that file:

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FYOUR_GITHUB_ORG%2FYOUR_REPO%2Fmain%2Finfra%2Fazuredeploy.json)

Until that URL is public, use the `az` command above. `infra/azuredeploy.json` is generated from `infra/main.bicep`.

## After the app is up

1. Create the console's Entra app registration as described in [ENTRA.md](ENTRA.md) and grant admin consent. Set the redirect URI to `https://YOUR_APP_FQDN/api/v1/auth/entra/callback`.
2. Put `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`, `ENTRA_TENANT_ID`, and `ENTRA_REDIRECT_URI` in Key Vault if the deploy did not. The container reads them as `ENTRA_*`. The public console is set to `USBC_AUTH=entra`, so it does not open as the sample admin.
3. For on-prem groups, create a read-only LDAPS bind account and store `AD_LDAPS_URL`, `AD_BIND_DN`, and `AD_BIND_PASSWORD`. Each organization still types its own base DN in Directory.
4. With `USBC_DEMO=0` the database starts empty. Sign in and create the organization on the first page.
5. Install the native agent with the scripts in [INTUNE.md](INTUNE.md). Point it at the gateway address (`gatewayFqdn`, TCP 443), and give it the CA file from the file share. The console URL does not accept agent traffic.

## Private networking

`networkMode` defaults to `private`. That creates a virtual network, puts the container environment on an internal ingress, and places PostgreSQL on a delegated subnet with public network access off. There is no `0.0.0.0` firewall rule. `require_secure_transport` is on. The console connects as `usbcontrol_app`, not the server admin. A private endpoint is created for Key Vault, and Key Vault public access defaults to off. If the first secret write cannot reach that endpoint, set `keyVaultPublicAccess` to true for that run and set it back to false afterward.

The console and the agent gateway are then reachable only from that network (or a VPN or jump host you add). The database is not on the public internet. The container registry stays public so a GitHub-hosted runner can push. Locking the registry to a private endpoint needs a runner inside the network. `networkMode=public` keeps the database on the private network and only exposes the container ingress.

## Monthly cost (estimate)

These are list-price estimates for East US, a small always-on deployment, checked against the Azure pricing calculator. They are not a quote.

| Piece | Estimate |
| --- | --- |
| Container Apps, 0.5 vCPU always on | about $31 |
| Container Apps, 1 GiB always on | about $8 |
| PostgreSQL Flexible Server B1ms | about $13 |
| 32 GB database storage | about $4 |
| Container Registry Basic | about $5 |
| Log Analytics, light use | about $3 |
| Key Vault and a 1 GB file share | about $1 |

A small public deployment is about **$65 to $90 per month**. Private mode stays in a similar range when you do not add a NAT gateway. A NAT gateway is about $32 more and is not part of this template.

## Security checklist

- The container runs the server as the `node` user. The image does not contain passwords, tokens, or `.env` files.
- The console on Azure uses `USBC_AUTH=entra`. Sign-in is the Entra app, not a password stored in this repository.
- Secrets live in Key Vault. The container app reads them with its managed identity (Key Vault Secrets User). The registry pull uses AcrPull. The registry admin user is off.
- PostgreSQL requires TLS (`require_secure_transport` and `PGSSLMODE=verify-full`). The server has no public firewall rule. The console uses the `usbcontrol_app` role. The admin password is used only by the init container that creates that role.
- The deployment identity is scoped to the resource group. It does not need a client secret.
- The Active Directory bind account is read-only. The Entra app uses the permissions in [ENTRA.md](ENTRA.md) and no directory write permission.
- Back up the agent certificate authority on the file share. Losing it means every computer enrolls again.
- Leave `USBC_LIVE_USB` unset so a Windows agent disables storage that is already installed. `0` is policy only. `1` also disables other blocked classes and is not a BadUSB control.
- The Windows agent replaces the numbered device-installation restriction values it owns. Windows Home may ignore Group Policy.
- Agents are not in this container. Install them with the Windows or Linux package, and do not put an enrollment token in git.
