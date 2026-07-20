import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { SmartThingsClient } from "./smartthingsApi.js";
import {
  deviceIdSchema,
  deviceStatusesSchema,
  cookingStateSchema,
  deviceHistorySchema,
  listDevicesSchema,
  powerConsumptionSchema,
  roomTemperatureMapSchema,
  ruleSchema,
  sceneSchema,
  sendCommandAndVerifySchema,
  sendCommandSchema,
  updateRuleSchema
} from "./validators.js";

const toText = (data: unknown) => ({
  content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }]
});

// Full SmartThings device/rule objects are huge (nested capability trees) and
// blow out an agent's context on a whole-home list. Compact list responses to
// what an agent needs to act; full detail stays available via get_device_* .
function capIds(d: any): string[] {
  const caps = new Set<string>();
  for (const c of d?.components ?? []) {
    for (const cap of c?.capabilities ?? []) {
      if (cap?.id) caps.add(cap.id);
    }
  }
  return [...caps];
}

const compactDevice = (d: any) => ({
  deviceId: d?.deviceId,
  label: d?.label ?? d?.name ?? null,
  name: d?.name ?? null,
  roomId: d?.roomId ?? null,
  locationId: d?.locationId ?? null,
  type: d?.type ?? null,
  capabilities: capIds(d)
});

function compactList(data: any, fn: (x: any) => unknown) {
  if (!data || !Array.isArray(data.items)) return data;
  return { count: data.items.length, items: data.items.map(fn) };
}

export async function createMcpServer(client: SmartThingsClient) {
  const server = new McpServer({
    name: "SmartThings MCP",
    version: "0.1.0"
  });

  const empty: Record<string, never> = {};

  server.tool("list_locations", empty, async (_input, _extra) => {
    const data = await client.listLocations();
    return toText(data);
  });

  server.tool("list_devices", listDevicesSchema, async (input, _extra) => {
    const data = await client.listDevices(input.locationId, input.installedAppId);
    let items: any[] = Array.isArray(data?.items) ? data.items : [];
    if (input.capability) {
      items = items.filter((d) => capIds(d).includes(input.capability as string));
    }
    if (input.nameContains) {
      const q = input.nameContains.toLowerCase();
      items = items.filter((d) => String(d?.label ?? d?.name ?? "").toLowerCase().includes(q));
    }
    return toText({ count: items.length, items: items.map(compactDevice) });
  });

  server.tool("get_power_consumption", powerConsumptionSchema, async (input, _extra) => {
    const data = await client.getPowerConsumption(input.locationId, input.installedAppId, input.refresh ?? false);
    return toText(data);
  });

  server.tool("get_cooking_state", cookingStateSchema, async (input, _extra) => {
    const data = await client.getCookingState(input.locationId, input.installedAppId);
    return toText(data);
  });

  server.tool("get_device_history", deviceHistorySchema, async (input, _extra) => {
    const data = await client.getDeviceHistory(
      input.deviceId,
      { locationId: input.locationId, after: input.after, limit: input.limit, capability: input.capability },
      input.installedAppId
    );
    return toText(data);
  });

  server.tool("list_devices_with_room_temperatures", roomTemperatureMapSchema, async (input, _extra) => {
    const data = await client.listDevicesWithRoomTemperatures(
      input.locationId,
      input.installedAppId,
      input.refresh ?? false
    );
    return toText(data);
  });

  server.tool("get_device_details", deviceIdSchema, async (input, _extra) => {
    const data = await client.getDeviceDetails(input.deviceId, input.installedAppId);
    return toText(data);
  });

  server.tool("get_device_status", deviceIdSchema, async (input, _extra) => {
    const data = await client.getDeviceStatus(input.deviceId, input.installedAppId);
    return toText(data);
  });

  server.tool("get_device_statuses", deviceStatusesSchema, async (input, _extra) => {
    const data = await client.getDeviceStatuses(
      input.locationId,
      input.deviceIds,
      input.installedAppId,
      input.concurrency
    );
    return toText(data);
  });

  server.tool("send_device_command", sendCommandSchema, async (input, _extra) => {
    const data = await client.sendDeviceCommand(input.deviceId, input.commands, input.installedAppId);
    return toText(data ?? { ok: true });
  });

  server.tool("send_device_command_and_verify", sendCommandAndVerifySchema, async (input, _extra) => {
    const data = await client.sendDeviceCommandAndVerify(
      input.deviceId,
      input.commands,
      input.expectations,
      input.attempts ?? 4,
      input.initialDelayMs ?? 800,
      input.backoffMultiplier ?? 1.8,
      input.installedAppId
    );
    return toText(data);
  });

  server.tool("list_scenes", empty, async (_input, _extra) => {
    const data = await client.listScenes();
    return toText(compactList(data, (s: any) => ({
      sceneId: s?.sceneId ?? s?.id,
      sceneName: s?.sceneName ?? s?.name ?? null,
      locationId: s?.locationId ?? null
    })));
  });

  server.tool("execute_scene", sceneSchema, async (input, _extra) => {
    const data = await client.executeScene(input.sceneId, input.installedAppId);
    return toText(data ?? { ok: true });
  });

  server.tool("list_rules", empty, async (_input, _extra) => {
    const data = await client.listRules();
    return toText(compactList(data, (r: any) => ({
      ruleId: r?.id,
      name: r?.name ?? null,
      numActions: Array.isArray(r?.actions) ? r.actions.length : undefined
    })));
  });

  server.tool("get_rule_details", ruleSchema, async (input, _extra) => {
    const data = await client.getRule(input.ruleId, input.installedAppId);
    return toText(data);
  });

  server.tool("update_rule", updateRuleSchema, async (input, _extra) => {
    const data = await client.updateRule(input.ruleId, input.rule, input.installedAppId);
    return toText(data ?? { ok: true });
  });

  return { server };
}
