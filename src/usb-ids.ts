export type UsbIdentity = { vendor: string; product: string; label: string };

const VENDORS: Record<string, string> = {
  "046d": "Logitech",
  "8087": "Intel",
  "0a12": "Cambridge Silicon Radio",
  "18a5": "Verbatim",
  "0451": "Texas Instruments",
  "0781": "SanDisk",
  "0951": "Kingston",
  "04e8": "Samsung",
  "05ac": "Apple",
  "413c": "Dell",
  "045e": "Microsoft",
  "0bda": "Realtek",
  "0930": "Toshiba",
  "058f": "Alcor Micro",
  "8564": "Transcend",
  "090c": "Silicon Motion",
  "13fe": "Kingston / Phison",
  "abcd": "Sample vendor",
  "0b0d": "Sample storage",
};

const PRODUCTS: Record<string, string> = {
  "046d:c52b": "Unifying receiver",
  "046d:c534": "Nano receiver",
  "046d:c31c": "Keyboard",
  "046d:c077": "Mouse",
  "0781:5581": "Ultra USB 3.0",
  "0781:5567": "Cruzer Blade",
  "0951:1666": "DataTraveler",
  "090c:1000": "USB flash drive",
  "05ac:12a8": "iPhone",
  "04e8:6860": "Galaxy phone",
  "045e:07fd": "Nano transceiver",
  "0bda:8153": "USB Ethernet",
  "8087:0029": "AX200 Bluetooth",
  "0a12:0001": "Bluetooth adapter",
};

export function usbVendorName(vendorId: string): string {
  return VENDORS[norm(vendorId)] || "";
}

export function usbProductName(vendorId: string, productId: string): string {
  return PRODUCTS[`${norm(vendorId)}:${norm(productId)}`] || "";
}

export function usbFriendlyName(input: { vendorId: string; productId: string; name?: string; className?: string }): UsbIdentity {
  const vendor = usbVendorName(input.vendorId) || (input.vendorId ? `VID ${norm(input.vendorId)}` : "Unknown vendor");
  const product = (input.name || "").trim() || usbProductName(input.vendorId, input.productId) || (input.productId ? `PID ${norm(input.productId)}` : "USB device");
  const klass = classLabel(input.className || "");
  return { vendor, product, label: `${vendor} ${product}${klass ? ` · ${klass}` : ""}`.trim() };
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

function norm(value: string): string {
  return (value || "").trim().toLowerCase().replace(/^0x/, "").padStart(4, "0");
}
