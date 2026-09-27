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

module.exports = { getAllowedTenants };
