import { USB_IDS_PACKED } from "./usb-ids-db.js";

export type UsbIdentity = { vendor: string; product: string; label: string };

type UsbTables = { vendors: Map<string, string>; products: Map<string, string> };

let tables: UsbTables | undefined;

function loadTables(): UsbTables {
  if (tables) return tables;
  const vendors = new Map<string, string>();
  const products = new Map<string, string>();
  for (const line of USB_IDS_PACKED.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const split = trimmed.indexOf(" ");
    if (split <= 0) continue;
    const key = trimmed.slice(0, split).toLowerCase();
    const name = trimmed.slice(split + 1).trim();
    if (!name) continue;
    if (key.includes(":")) products.set(key, name);
    else vendors.set(key, name);
  }
  tables = { vendors, products };
  return tables;
}

export function usbVendorName(vendorId: string): string {
  const id = hexId(vendorId);
  if (!id) return "";
  return loadTables().vendors.get(id) || "";
}

export function usbProductName(vendorId: string, productId: string): string {
  const vendor = hexId(vendorId);
  const product = hexId(productId);
  if (!vendor || !product) return "";
  return loadTables().products.get(`${vendor}:${product}`) || "";
}

export function usbIdPair(vendorId: string, productId: string): string {
  const vendor = hexId(vendorId);
  const product = hexId(productId);
  if (vendor && product) return `${vendor}:${product}`;
  if (vendor) return vendor;
  if (product) return product;
  return "—";
}

export function usbChartLabel(input: { vendorId?: string; productId?: string; name?: string; className?: string }): string {
  const vendor = usbVendorName(input.vendorId || "");
  const product = usbProductName(input.vendorId || "", input.productId || "");
  if (vendor && product) return `${vendor} ${product}`;
  const deviceName = (input.name || "").trim();
  if (deviceName && deviceName.toLowerCase() !== "unknown") return deviceName;
  if (vendor) return vendor;
  const pair = usbIdPair(input.vendorId || "", input.productId || "");
  if (pair !== "—") return pair;
  const klass = classLabel(input.className || "");
  return klass && klass !== "Other" ? klass : "USB device";
}

export function usbFriendlyName(input: { vendorId: string; productId: string; name?: string; className?: string }): UsbIdentity {
  const vendorId = hexId(input.vendorId);
  const productId = hexId(input.productId);
  const vendor = usbVendorName(input.vendorId) || (vendorId ? `VID ${vendorId}` : "Unknown vendor");
  const named = (input.name || "").trim();
  const product = (named && named.toLowerCase() !== "unknown" ? named : "") || usbProductName(input.vendorId, input.productId) || (productId ? `PID ${productId}` : "USB device");
  const klass = classLabel(input.className || "");
  const ids = usbIdPair(input.vendorId, input.productId);
  const label = vendorId || productId
    ? `${vendor} ${product}${klass ? ` · ${klass}` : ""}`.trim()
    : (named || klass || "USB device");
  return { vendor, product, label: ids === "—" && !named ? (klass || "USB device") : label };
}

export function serialLabel(serial: string | undefined): string {
  const value = (serial || "").trim();
  if (!value || value.toLowerCase() === "unknown") return "No serial";
  return value;
}

export function classLabel(value: string): string {
  const key = (value || "").trim().toLowerCase();
  const labels: Record<string, string> = {
    storage: "Mass Storage",
    volume: "Mass Storage",
    hid: "HID",
    keyboard: "HID",
    camera: "Camera/Webcam",
    bluetooth: "Bluetooth",
    audio: "Audio",
    network: "Network/USB-Ethernet",
    usbnetwork: "Network/USB-Ethernet",
    printer: "Printer",
    hub: "Hub",
    mtp: "MTP/Phone",
    phone: "MTP/Phone",
    smartcard: "Smart Card",
    "smart-card": "Smart Card",
  };
  return labels[key] || (key ? "Other" : "Other");
}

export const DEVICE_TYPE_CLASSES = [
  "Mass Storage",
  "HID",
  "Camera/Webcam",
  "Bluetooth",
  "Audio",
  "Network/USB-Ethernet",
  "Printer",
  "Hub",
  "MTP/Phone",
  "Smart Card",
  "Other",
] as const;

function hexId(value: string): string {
  const raw = (value || "").trim().toLowerCase().replace(/^0x/, "");
  if (!raw || !/^[0-9a-f]{1,4}$/.test(raw)) return "";
  return raw.padStart(4, "0");
}
