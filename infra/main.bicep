// USB Control console on Azure Container Apps.
// Endpoint agents are not deployed by this file.
// Passwords are secure parameters. This file does not contain secret values.

targetScope = 'resourceGroup'

@description('Short label for this dedicated instance. Letters, digits, and hyphens, 2 to 24 characters. It is used in tags and the resource group you choose.')
@minLength(2)
@maxLength(24)
param customerName string

@description('Azure region for every resource in this stack.')
param location string = resourceGroup().location

@description('Container image. Leave empty on the first deploy so the app can be created before the image exists. The workflow then sets the real image.')
param containerImage string = ''

@secure()
@description('PostgreSQL administrator password. Use letters and digits so it is safe inside a connection URL.')
param postgresAdminPassword string

@secure()
@description('Console session signing secret.')
param sessionSecret string

@secure()
@description('Entra application client id. Leave empty and set the Key Vault secret later if you do not have it yet.')
param entraClientId string = ''

@secure()
param entraClientSecret string = ''

@secure()
param entraTenantId string = ''

@secure()
param entraRedirectUri string = ''

@secure()
param adLdapsUrl string = ''

@secure()
param adBindDn string = ''

@secure()
param adBindPassword string = ''

@description('1 seeds the sample organizations. 0 starts empty so the first admin creates the organization.')
@allowed([ '0', '1' ])
param demoData string = '0'

@description('public exposes HTTPS on the internet. private puts the console and database on a virtual network.')
@allowed([ 'public', 'private' ])
param networkMode string = 'private'

@description('Leave this false. Turn it on only for the first secret write if the deployer cannot reach the private endpoint, then set it back to false.')
param keyVaultPublicAccess bool = false

@secure()
@description('Password for the usbcontrol_app database role. The console does not receive the server admin password.')
param postgresAppPassword string = ''

@secure()
@description('HMAC key for the audit chain.')
param auditKey string = ''

@secure()
@description('Passphrase for the agent CA private key. Empty leaves the key unencrypted on the volume.')
param caPassphrase string = ''

var suffix = uniqueString(resourceGroup().id)
var acrName = 'usb${suffix}'
var kvName = 'usb-kv-${take(suffix, 13)}'
var pgName = 'usb-pg-${suffix}'
var image = containerImage != '' ? containerImage : 'mcr.microsoft.com/k8se/quickstart:latest'
var targetPort = containerImage != '' ? 3000 : 80
var useAcr = contains(image, '.azurecr.io')
var postgresHost = '${pgName}.postgres.database.azure.com'

var requiredSecrets = [
  { name: 'postgres-app-password', value: postgresAppPassword, env: 'PGPASSWORD' }
  { name: 'usbc-session-secret', value: sessionSecret, env: 'USBC_SESSION_SECRET' }
  { name: 'usbc-audit-key', value: auditKey, env: 'USBC_AUDIT_KEY' }
  { name: 'usbc-ca-passphrase', value: caPassphrase, env: 'USBC_CA_PASSPHRASE' }
]
var adminSecret = [
  { name: 'postgres-admin-password', value: postgresAdminPassword, env: '' }
]
var entraSecrets = entraClientId != '' && entraClientSecret != '' ? [
  { name: 'entra-client-id', value: entraClientId, env: 'ENTRA_CLIENT_ID' }
  { name: 'entra-client-secret', value: entraClientSecret, env: 'ENTRA_CLIENT_SECRET' }
  { name: 'entra-tenant-id', value: entraTenantId, env: 'ENTRA_TENANT_ID' }
  { name: 'entra-redirect-uri', value: entraRedirectUri, env: 'ENTRA_REDIRECT_URI' }
] : []
var adSecrets = adLdapsUrl != '' && adBindPassword != '' ? [
  { name: 'ad-ldaps-url', value: adLdapsUrl, env: 'AD_LDAPS_URL' }
  { name: 'ad-bind-dn', value: adBindDn, env: 'AD_BIND_DN' }
  { name: 'ad-bind-password', value: adBindPassword, env: 'AD_BIND_PASSWORD' }
] : []
var appSecrets = concat(requiredSecrets, entraSecrets, adSecrets)
var storedSecrets = concat(appSecrets, adminSecret)

var dbInit = '''
set -eu
case "$APP_PASSWORD" in
  *[!A-Za-z0-9]*) echo "app password must be alphanumeric" >&2; exit 1 ;;
esac
export PGPASSWORD="$ADMIN_PASSWORD"
psql "host=$PGHOST port=5432 user=usbcadmin dbname=usbcontrol sslmode=require" -v ON_ERROR_STOP=1 -c "CREATE ROLE usbcontrol_app LOGIN PASSWORD '$APP_PASSWORD' NOSUPERUSER NOCREATEDB NOCREATEROLE" || psql "host=$PGHOST port=5432 user=usbcadmin dbname=usbcontrol sslmode=require" -v ON_ERROR_STOP=1 -c "ALTER ROLE usbcontrol_app WITH LOGIN PASSWORD '$APP_PASSWORD'"
psql "host=$PGHOST port=5432 user=usbcadmin dbname=usbcontrol sslmode=require" -v ON_ERROR_STOP=1 -c "GRANT CONNECT ON DATABASE usbcontrol TO usbcontrol_app" -c "GRANT USAGE, CREATE ON SCHEMA public TO usbcontrol_app"
'''

var plainEnv = [
  { name: 'PGHOST', value: postgresHost }
  { name: 'PGUSER', value: 'usbcontrol_app' }
  { name: 'PGDATABASE', value: 'usbcontrol' }
  { name: 'PGSSLMODE', value: 'verify-full' }
  { name: 'PGPORT', value: '5432' }
  { name: 'USBC_STAGE', value: 'production' }
  { name: 'USBC_AUTH', value: 'entra' }
  { name: 'USBC_DEMO', value: demoData }
  { name: 'USBC_TLS_DIR', value: '/var/lib/usb-control/tls' }
  { name: 'PORT', value: '3000' }
]
var secretEnv = [for item in appSecrets: { name: item.env, secretRef: item.name }]

resource law 'Microsoft.OperationalInsights/workspaces@2022-10-01' = {
  name: 'usb-control-logs'
  location: location
  tags: { product: 'usb-control', customer: customerName }
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'usb-control-app'
  location: location
  tags: { product: 'usb-control', customer: customerName }
}

resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: acrName
  location: location
  sku: { name: 'Basic' }
  tags: { product: 'usb-control', customer: customerName }
  properties: { adminUserEnabled: false }
}

resource acrPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(acr.id, identity.id, '7f951fda-4b1e-45a0-99c8-b4d0da8471b7')
  scope: acr
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951fda-4b1e-45a0-99c8-b4d0da8471b7')
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: kvName
  location: location
  tags: { product: 'usb-control', customer: customerName }
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
    publicNetworkAccess: keyVaultPublicAccess ? 'Enabled' : 'Disabled'
  }
}

resource kvSecretsUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kv.id, identity.id, '4633458b-17de-408a-b874-0445c86b69e6')
  scope: kv
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource kvSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = [for item in storedSecrets: {
  parent: kv
  name: item.name
  properties: { value: item.value }
}]

resource vnet 'Microsoft.Network/virtualNetworks@2023-11-01' = {
  name: 'usb-control-vnet'
  location: location
  tags: { product: 'usb-control', customer: customerName }
  properties: {
    addressSpace: { addressPrefixes: [ '10.0.0.0/16' ] }
    subnets: [
      {
        name: 'aca'
        properties: {
          addressPrefix: '10.0.0.0/23'
          delegations: [ { name: 'aca', properties: { serviceName: 'Microsoft.App/environments' } } ]
        }
      }
      {
        name: 'postgres'
        properties: {
          addressPrefix: '10.0.2.0/28'
          delegations: [ { name: 'pg', properties: { serviceName: 'Microsoft.DBforPostgreSQL/flexibleServers' } } ]
        }
      }
      {
        name: 'endpoints'
        properties: { addressPrefix: '10.0.3.0/24' }
      }
    ]
  }
}

resource pgDns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: '${pgName}.private.postgres.database.azure.com'
  location: 'global'
}

resource pgDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: pgDns
  name: 'usb-control'
  location: 'global'
  properties: { registrationEnabled: false, virtualNetwork: { id: vnet.id } }
}

resource pg 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = {
  name: pgName
  location: location
  tags: { product: 'usb-control', customer: customerName }
  sku: { name: 'Standard_B1ms', tier: 'Burstable' }
  properties: {
    version: '16'
    administratorLogin: 'usbcadmin'
    administratorLoginPassword: postgresAdminPassword
    storage: { storageSizeGB: 32 }
    backup: { backupRetentionDays: 7, geoRedundantBackup: 'Disabled' }
    highAvailability: { mode: 'Disabled' }
    network: {
      delegatedSubnetResourceId: '${vnet.id}/subnets/postgres'
      privateDnsZoneArmResourceId: pgDns.id
      publicNetworkAccess: 'Disabled'
    }
  }
  dependsOn: [ pgDnsLink ]
}

resource pgTls 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2024-08-01' = {
  parent: pg
  name: 'require_secure_transport'
  properties: { value: 'on', source: 'user-override' }
}

resource pgDatabase 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2024-08-01' = {
  parent: pg
  name: 'usbcontrol'
  properties: { charset: 'UTF8', collation: 'en_US.utf8' }
}

resource storage 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'usbtls${suffix}'
  location: location
  tags: { product: 'usb-control', customer: customerName }
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    publicNetworkAccess: 'Enabled'
    networkAcls: { defaultAction: 'Deny', bypass: 'AzureServices' }
  }
}

resource fileService 'Microsoft.Storage/storageAccounts/fileServices@2023-01-01' = {
  parent: storage
  name: 'default'
}

resource share 'Microsoft.Storage/storageAccounts/fileServices/shares@2023-01-01' = {
  parent: fileService
  name: 'tls'
  properties: { shareQuota: 1 }
}

var environmentProperties = union({
  appLogsConfiguration: {
    destination: 'log-analytics'
    logAnalyticsConfiguration: {
      customerId: law.properties.customerId
      sharedKey: law.listKeys().primarySharedKey
    }
  }
}, {
  vnetConfiguration: {
    infrastructureSubnetId: '${vnet.id}/subnets/aca'
    internal: networkMode == 'private'
  }
})

resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'usb-control-env'
  location: location
  tags: { product: 'usb-control', customer: customerName }
  properties: environmentProperties
}

resource envStorage 'Microsoft.App/managedEnvironments/storages@2024-03-01' = {
  parent: env
  name: 'tls'
  properties: {
    azureFile: {
      accountName: storage.name
      accountKey: storage.listKeys().keys[0].value
      shareName: share.name
      accessMode: 'ReadWrite'
    }
  }
}

resource app 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'usb-control'
  location: location
  tags: { product: 'usb-control', customer: customerName }
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${identity.id}': {} } }
  properties: {
    managedEnvironmentId: env.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: networkMode == 'public'
        targetPort: targetPort
        transport: 'auto'
        allowInsecure: false
      }
      secrets: [for item in storedSecrets: {
        name: item.name
        keyVaultUrl: '${kv.properties.vaultUri}secrets/${item.name}'
        identity: identity.id
      }]
      registries: useAcr ? [ { server: acr.properties.loginServer, identity: identity.id } ] : []
    }
    template: {
      containers: [ {
        name: 'console'
        image: image
        resources: { cpu: json('0.5'), memory: '1Gi' }
        env: concat(plainEnv, secretEnv)
        volumeMounts: [ { volumeName: 'tls', mountPath: '/var/lib/usb-control' } ]
        probes: containerImage == '' ? [] : [
          { type: 'Liveness', httpGet: { path: '/api/health', port: 3000, scheme: 'HTTP' }, initialDelaySeconds: 15, periodSeconds: 30, failureThreshold: 3 }
          { type: 'Readiness', httpGet: { path: '/api/health', port: 3000, scheme: 'HTTP' }, initialDelaySeconds: 5, periodSeconds: 10, failureThreshold: 3 }
        ]
      } ]
      scale: { minReplicas: 1, maxReplicas: 1 }
      initContainers: [ {
        name: 'db-role'
        image: 'postgres:16.6-alpine'
        command: [ '/bin/sh', '-c', dbInit ]
        env: [
          { name: 'PGHOST', value: postgresHost }
          { name: 'ADMIN_PASSWORD', secretRef: 'postgres-admin-password' }
          { name: 'APP_PASSWORD', secretRef: 'postgres-app-password' }
        ]
        resources: { cpu: json('0.25'), memory: '0.5Gi' }
      } ]
      volumes: [ { name: 'tls', storageType: 'AzureFile', storageName: envStorage.name } ]
    }
  }
  dependsOn: [ acrPull, kvSecretsUser, kvSecret, pgDatabase, pgTls ]
}

resource gateway 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'usb-control-gateway'
  location: location
  tags: { product: 'usb-control', customer: customerName }
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${identity.id}': {} } }
  properties: {
    managedEnvironmentId: env.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: networkMode == 'public'
        targetPort: containerImage != '' ? 8443 : 80
        exposedPort: 443
        transport: 'tcp'
      }
      secrets: [for item in storedSecrets: {
        name: item.name
        keyVaultUrl: '${kv.properties.vaultUri}secrets/${item.name}'
        identity: identity.id
      }]
      registries: useAcr ? [ { server: acr.properties.loginServer, identity: identity.id } ] : []
    }
    template: {
      containers: [ {
        name: 'gateway'
        image: image
        resources: { cpu: json('0.5'), memory: '1Gi' }
        env: concat(plainEnv, secretEnv, [ { name: 'USBC_ROLE', value: 'gateway' } ])
        volumeMounts: [ { volumeName: 'tls', mountPath: '/var/lib/usb-control' } ]
      } ]
      initContainers: [ {
        name: 'db-role'
        image: 'postgres:16.6-alpine'
        command: [ '/bin/sh', '-c', dbInit ]
        env: [
          { name: 'PGHOST', value: postgresHost }
          { name: 'ADMIN_PASSWORD', secretRef: 'postgres-admin-password' }
          { name: 'APP_PASSWORD', secretRef: 'postgres-app-password' }
        ]
        resources: { cpu: json('0.25'), memory: '0.5Gi' }
      } ]
      scale: { minReplicas: 1, maxReplicas: 1 }
      volumes: [ { name: 'tls', storageType: 'AzureFile', storageName: envStorage.name } ]
    }
  }
  dependsOn: [ acrPull, kvSecretsUser, kvSecret, pgDatabase, pgTls ]
}

resource kvEndpoint 'Microsoft.Network/privateEndpoints@2023-11-01' = {
  name: 'usb-kv-endpoint'
  location: location
  properties: {
    subnet: { id: '${vnet.id}/subnets/endpoints' }
    privateLinkServiceConnections: [ {
      name: 'vault'
      properties: {
        privateLinkServiceId: kv.id
        groupIds: [ 'vault' ]
      }
    } ]
  }
}

resource kvDns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
}

resource kvDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: kvDns
  name: 'usb-control'
  location: 'global'
  properties: { registrationEnabled: false, virtualNetwork: { id: vnet.id } }
}

output containerAppFqdn string = app.properties.configuration.ingress.fqdn
output containerAppName string = app.name
output acrLoginServer string = acr.properties.loginServer
output acrName string = acr.name
output keyVaultName string = kv.name
output postgresHost string = pg.properties.fullyQualifiedDomainName
output identityClientId string = identity.properties.clientId
output gatewayFqdn string = gateway.properties.configuration.ingress.fqdn
