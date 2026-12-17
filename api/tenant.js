'use strict';

/**
 * api/tenant.js
 *
 * Resolves the list of tenants an authenticated user is allowed to query.
 * Data source: DynamoDB table `dvly-user-tenant-map`
 *   PK: userId  (Auth0 sub, e.g. "auth0|abc123")
 *   SK: tenantId (e.g. "dvly-cust1")
 *
 * The Lambda execution role must have dynamodb:Query on this table.
 */

const { DynamoDBClient, QueryCommand } = require('@aws-sdk/client-dynamodb');
const { unmarshall } = require('@aws-sdk/util-dynamodb');
const mcp = require('./mcp');

const AWS_REGION  = process.env.AWS_REGION  || 'us-east-1';
const TABLE_NAME  = process.env.TENANT_TABLE || 'dvly-user-tenant-map';

const ddb = new DynamoDBClient({ region: AWS_REGION });

/**
 * Query DynamoDB by a single key value and return the list of tenantIds.
 *
 * @param {string} key
 * @returns {Promise<string[]>}
 */
async function queryTenants(key) {
  const command = new QueryCommand({
    TableName:              TABLE_NAME,
    KeyConditionExpression: 'userId = :uid',
    ExpressionAttributeValues: {
      ':uid': { S: key },
    },
    ProjectionExpression: 'tenantId',
  });
  const response = await ddb.send(command);
  return (response.Items || [])
    .map(item => unmarshall(item).tenantId)
    .filter(Boolean);
}

/**
 * Returns the list of tenantIds that `userId` is authorised to query.
 * First tries the Auth0 `sub` (canonical); falls back to `email` when the
 * sub lookup returns nothing — mirrors the authorizer's behaviour so that
 * seed records keyed by email work during initial setup.
 *
 * @param {string} userId - Auth0 `sub` claim from the verified JWT
 * @param {string|null} [email] - Email from the verified id_token (optional)
 * @returns {Promise<string[]>}
 */
async function getAllowedTenants(userId, email = null) {
  if (!userId) return [];

  try {
    const bySub = await queryTenants(userId);
    if (bySub.length > 0) return bySub;

    // Fallback: look up by email (used during initial setup before sub is seeded)
    if (email) {
      const byEmail = await queryTenants(email);
      if (byEmail.length > 0) {
        console.log('[tenant] resolved tenants via email fallback for sub:', userId);
        return byEmail;
      }
    }

    return [];
  } catch (err) {
    console.warn(`[tenant] DynamoDB query failed for user ${userId}:`, err.message);
    return [];
  }
}

/**
 * Resolve human-readable details (name, domain, status) for a set of tenant ids
 * via the DVLY Reports service. The mapping table stores only tenant ids, so this
 * enriches them into a tenant inventory the assistant can talk about by name.
 *
 * @param {string[]} tenantIds
 * @returns {Promise<Array<{tenant_id:string, tenant_name?:string, domain?:string, status?:string}>>}
 */
async function getTenantInventory(tenantIds) {
  const ids = (tenantIds || []).filter(Boolean);
  if (ids.length === 0) return [];

  // One M2M token shared across the fan-out; if it fails, fall back to bare ids.
  let token = null;
  try {
    token = await mcp.getM2MToken();
  } catch (err) {
    console.warn('[tenant] inventory M2M token failed:', err.message);
  }

  return Promise.all(ids.map(async (id) => {
    if (!token) return { tenant_id: id };
    try {
      const res = await fetch(`${mcp.REPORTS_API_URL}/tenants/${encodeURIComponent(id)}/status`, {
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
      });
      if (!res.ok) return { tenant_id: id };
      const body = await res.json();
      return {
        tenant_id:   body.tenant_id || id,
        tenant_name: body.tenant_name,
        domain:      body.domain,
        status:      body.status,
        custom_domain: body.custom_domain,
        custom_domain_app_url: body.custom_domain_app_url,
        custom_domain_apex: body.custom_domain_apex,
        custom_domain_rp_id: body.custom_domain_rp_id,
        custom_domain_status: body.custom_domain_status,
        custom_domain_verification_status: body.custom_domain_verification_status,
        custom_domain_cname_name: body.custom_domain_cname_name,
        custom_domain_cname_value: body.custom_domain_cname_value,
        custom_domain_error: body.custom_domain_error,
        custom_domain_verification_methods: body.custom_domain_verification_methods,
      };
    } catch (err) {
      console.warn(`[tenant] inventory lookup failed for ${id}:`, err.message);
      return { tenant_id: id };
    }
  }));
}

module.exports = { getAllowedTenants, getTenantInventory };
