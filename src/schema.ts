import type { SchemaValidationError, SchemaValidationResult } from "./types.js";

export type JsonSchemaType =
  | "object"
  | "array"
  | "string"
  | "number"
  | "integer"
  | "boolean"
  | "null";

export interface SimpleJsonSchema {
  $id?: string;
  type?: JsonSchemaType | JsonSchemaType[];
  required?: string[];
  properties?: Record<string, SimpleJsonSchema>;
  additionalProperties?: boolean;
  items?: SimpleJsonSchema;
  enum?: unknown[];
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  pattern?: string;
}

function getValueType(value: unknown): JsonSchemaType {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  const t = typeof value;
  if (t === "number") return Number.isInteger(value) ? "integer" : "number";
  if (t === "string") return "string";
  if (t === "boolean") return "boolean";
  return "object";
}

function matchesType(value: unknown, expected: JsonSchemaType | JsonSchemaType[]): boolean {
  const allowed = Array.isArray(expected) ? expected : [expected];
  const actual = getValueType(value);
  if (allowed.includes(actual)) return true;
  if (actual === "integer" && allowed.includes("number")) return true;
  return false;
}

/**
 * Deterministic zero-dependency JSON Schema validator for agent outputs and API payloads.
 * Detects structural schema drift and reports exact JSONPath violations.
 */
export function validateJsonSchema(
  data: unknown,
  schema: SimpleJsonSchema,
  schemaId?: string,
): SchemaValidationResult {
  const errors: SchemaValidationError[] = [];
  let checkedFields = 0;

  function walk(val: unknown, node: SimpleJsonSchema, path: string): void {
    checkedFields++;

    if (node.type !== undefined && !matchesType(val, node.type)) {
      errors.push({
        path,
        keyword: "type",
        message: `Expected type ${Array.isArray(node.type) ? node.type.join("|") : node.type}, got ${getValueType(val)}`,
      });
      return;
    }

    if (node.enum !== undefined && !node.enum.some((e) => Object.is(e, val))) {
      errors.push({
        path,
        keyword: "enum",
        message: `Value ${JSON.stringify(val)} is not in enum [${node.enum.map((e) => JSON.stringify(e)).join(", ")}]`,
      });
    }

    if (typeof val === "string") {
      if (node.minLength !== undefined && val.length < node.minLength) {
        errors.push({
          path,
          keyword: "minLength",
          message: `String length ${val.length} is less than minLength ${node.minLength}`,
        });
      }
      if (node.maxLength !== undefined && val.length > node.maxLength) {
        errors.push({
          path,
          keyword: "maxLength",
          message: `String length ${val.length} exceeds maxLength ${node.maxLength}`,
        });
      }
      if (node.pattern !== undefined) {
        const re = new RegExp(node.pattern);
        if (!re.test(val)) {
          errors.push({
            path,
            keyword: "pattern",
            message: `String does not match pattern /${node.pattern}/`,
          });
        }
      }
    }

    if (typeof val === "number") {
      if (node.minimum !== undefined && val < node.minimum) {
        errors.push({
          path,
          keyword: "minimum",
          message: `Number ${val} is less than minimum ${node.minimum}`,
        });
      }
      if (node.maximum !== undefined && val > node.maximum) {
        errors.push({
          path,
          keyword: "maximum",
          message: `Number ${val} exceeds maximum ${node.maximum}`,
        });
      }
    }

    if (Array.isArray(val)) {
      if (node.minItems !== undefined && val.length < node.minItems) {
        errors.push({
          path,
          keyword: "minItems",
          message: `Array length ${val.length} is less than minItems ${node.minItems}`,
        });
      }
      if (node.items) {
        for (let i = 0; i < val.length; i++) {
          walk(val[i], node.items, `${path}[${i}]`);
        }
      }
    }

    if (val !== null && typeof val === "object" && !Array.isArray(val)) {
      const obj = val as Record<string, unknown>;
      if (node.required) {
        for (const reqKey of node.required) {
          if (!(reqKey in obj) || obj[reqKey] === undefined) {
            errors.push({
              path: `${path}.${reqKey}`,
              keyword: "required",
              message: `Missing required property "${reqKey}"`,
            });
          }
        }
      }
      if (node.properties) {
        for (const [key, propSchema] of Object.entries(node.properties)) {
          if (key in obj && obj[key] !== undefined) {
            walk(obj[key], propSchema, `${path}.${key}`);
          }
        }
      }
      if (node.additionalProperties === false && node.properties) {
        const known = new Set(Object.keys(node.properties));
        for (const key of Object.keys(obj)) {
          if (!known.has(key)) {
            errors.push({
              path: `${path}.${key}`,
              keyword: "additionalProperties",
              message: `Unexpected property "${key}"`,
            });
          }
        }
      }
    }
  }

  walk(data, schema, "$");

  return {
    valid: errors.length === 0,
    schemaId: schemaId ?? schema.$id ?? "veriswarm.schema.v1",
    checkedFields,
    errors,
  };
}

export const INSPECTOR_OUTPUT_SCHEMA: SimpleJsonSchema = {
  $id: "veriswarm.inspector.output.v1",
  type: "object",
  required: ["url", "statusCode", "securityHeaderScore", "domAudit", "mode"],
  properties: {
    url: { type: "string", minLength: 8, pattern: "^https?://" },
    statusCode: { type: "integer", minimum: 100, maximum: 599 },
    securityHeaderScore: { type: "number", minimum: 0, maximum: 100 },
    mode: { type: "string", enum: ["full_dom", "fallback_headers_only"] },
    domAudit: {
      type: "object",
      required: ["hasTitle", "scriptCount", "trackingPixels", "a11yIssueCount"],
      properties: {
        hasTitle: { type: "boolean" },
        scriptCount: { type: "integer", minimum: 0 },
        trackingPixels: { type: "array", items: { type: "string" } },
        a11yIssueCount: { type: "integer", minimum: 0 },
      },
    },
  },
};

export const MISSION_REQUEST_SCHEMA: SimpleJsonSchema = {
  $id: "veriswarm.mission.request.v1",
  type: "object",
  required: ["targetUrl"],
  properties: {
    targetUrl: { type: "string", minLength: 4, maxLength: 2048 },
    profile: {
      type: "string",
      enum: [
        "production_readiness",
        "agentic_discoverability",
        "ecommerce_stack",
        "custom",
      ],
    },
    customPolicy: { type: "string", maxLength: 1000 },
    simulateFailure: {
      type: "string",
      enum: ["none", "http_503", "timeout", "schema_drift", "ssrf_attack"],
    },
  },
};
