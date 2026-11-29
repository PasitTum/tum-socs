// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

export interface UserProfile {
  username: string;
  fullName: string;
  role: 'Administrator' | 'SOCAnalyst' | 'ComplianceAuditor' | string;
  department: string;
  permissions?: string[];
}

export interface LoginResponse {
  token: string;
  tokenType: string;
  expiresInSeconds: number;
  user: UserProfile;
  authFlow?: 'oauth2_pkce' | 'legacy_password';
}

export interface PermissionDefinition {
  code: string;
  module: string;
  name: string;
  description: string;
}

export interface PermissionCatalogResponse {
  permissions: PermissionDefinition[];
  roleTemplates: Record<string, string[]>;
}

export interface OidcExternalProviderInfo {
  enabled: boolean;
  displayName: string;
  loginUrl: string;
}

export interface OidcProvidersResponse {
  localLoginEnabled: boolean;
  oauth2DiscoveryUrl: string;
  jwksUrl: string;
  externalProvider: OidcExternalProviderInfo | null;
}

export interface OAuth2AuthorizeRequest {
  username: string;
  password: string;
  clientId: string;
  redirectUri: string;
  responseType: 'code';
  scope: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
  state: string;
  nonce: string;
}

export interface OAuth2AuthorizeResponse {
  code: string;
  state: string;
  redirectUri: string;
  expiresIn: number;
}

export interface OAuth2TokenRequest {
  grant_type: 'authorization_code' | 'refresh_token';
  code?: string;
  redirect_uri?: string;
  client_id: string;
  code_verifier?: string;
  refresh_token?: string;
}

export interface OAuth2TokenResponse {
  access_token: string;
  id_token?: string;
  refresh_token?: string;
  token_type: string;
  expires_in: number;
  scope?: string;
  user: UserProfile;
}

export interface OidcConfig {
  enabled: boolean;
  displayName: string;
  providerType?: string;
  authProtocol?: 'auto' | 'oidc' | 'oauth2' | string;
  authority: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  userInfoEndpoint?: string;
  clientId: string;
  hasClientSecret: boolean;
  clientSecretMasked?: string | null;
  scopes: string[];
  roleClaimName: string;
  roleMappings: Record<string, string>;
  defaultRole: string;
  allowLocalLogin: boolean;
  callbackPath: string;
  updatedAtUtc?: string | null;
}

export interface UpdateOidcConfigRequest {
  enabled: boolean;
  displayName: string;
  providerType?: string;
  authProtocol?: 'auto' | 'oidc' | 'oauth2' | string;
  authority: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  userInfoEndpoint?: string;
  clientId: string;
  clientSecret?: string;
  clearClientSecret?: boolean;
  scopes: string[];
  roleClaimName: string;
  roleMappings: Record<string, string>;
  defaultRole: string;
  allowLocalLogin: boolean;
  callbackPath?: string;
}

export interface OidcDiscoveryTestResult {
  success: boolean;
  authProtocol?: string | null;
  issuer?: string | null;
  authorizationEndpoint?: string | null;
  tokenEndpoint?: string | null;
  userInfoEndpoint?: string | null;
  jwksUri?: string | null;
  message: string;
  latencyMs: number;
}

export interface DatasetItemInfo {
  id: string;
  name: string;
  category: string;
  source: string;
  description: string;
  mitreTechniques: string[];
  recordCount: number;
}

export interface DatasetCatalogResponse {
  datasets: DatasetItemInfo[];
  totalAvailableRecords: number;
}

export interface DatasetOperationResult {
  success: boolean;
  message: string;
  ingestedCount: number;
  threatMatchesCount: number;
  piiRedactedCount: number;
  globalMerkleRoot: string;
  timestampUtc: string;
}
