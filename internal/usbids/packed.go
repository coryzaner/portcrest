package usbids

// packed is the curated local USB ID table shared with the portal Wave 1 mappings.
// Format: `vid Name` or `vid:pid Name`. Lookups never use the network.
const packed = `
046d Logitech
046d:c52b Unifying Receiver
046d:c534 Nano Receiver
046d:c31c Keyboard K120
046d:c077 Mouse
046d:c52f Unifying Receiver
046d:c548 Logi Bolt Receiver
046d:c534 Nano Receiver
046d:082d HD Pro Webcam C920
046d:0825 Webcam C270
046d:0892 C920 HD Pro Webcam
046d:0a44 Headset
0781 SanDisk
0781:5581 Ultra
0781:5567 Cruzer Blade
0781:5575 Cruzer Glide
0781:5583 Ultra Fit
0781:5591 Ultra Flair
0781:5590 Ultra Dual Drive
0781:5588 Extreme
0781:5580 Extreme
0781:5151 Cruzer Micro
0781:5406 Cruzer
0951 Kingston
0951:1666 DataTraveler 100 G3
0951:1665 DataTraveler 3.0
0951:1643 DataTraveler G3
0951:1603 DataTraveler
0951:168a DataTraveler SE9
04e8 Samsung
04e8:6860 Galaxy
04e8:61b6 M3 Portable
04e8:61f5 Portable SSD T5
04e8:61fb Portable SSD T7
05ac Apple
05ac:12a8 iPhone
05ac:12ab iPad
05ac:024f Aluminium Keyboard
05ac:0304 Optical USB Mouse
413c Dell
413c:2107 USB Keyboard
413c:301a Dell MS116 Optical Mouse
413c:2113 KB216 Keyboard
045e Microsoft
045e:07fd Nano Transceiver
045e:07b2 Microsoft 2.4GHz Transceiver v9.0
045e:0745 Microsoft Nano Transceiver v1.0
045e:00cb Basic Optical Mouse v2.0
045e:0750 Wired Keyboard 600
045e:07f8 Wired Keyboard 600
0bda Realtek
0bda:8153 USB 10/100/1000 LAN
0bda:8152 USB 10/100 LAN
0bda:5411 USB2.1 Hub
0bda:0411 Hub
0930 Toshiba
0930:6545 Kingston DataTraveler 102
058f Alcor Micro
058f:6387 Flash Drive
058f:1234 Flash Drive
8564 Transcend
8564:1000 JetFlash
090c Silicon Motion
090c:1000 Flash Drive
13fe Kingston Technology Company Inc.
13fe:5500 Flash Drive
8087 Intel
8087:0029 AX200 Bluetooth
8087:0a2b Bluetooth wireless interface
8087:0026 AX201 Bluetooth
0a12 Cambridge Silicon Radio
0a12:0001 Bluetooth Dongle
18a5 Verbatim
18a5:0243 Store n Go
0451 Texas Instruments
0451:8142 TUSB8041 4-Port Hub
1058 Western Digital
1058:25a3 Elements Desktop
1058:25ee My Passport
1058:2621 Elements
0bc2 Seagate
0bc2:ab24 Backup Plus
0bc2:2322 Expansion
0bc2:ab38 Backup Plus Hub
125f A-DATA
125f:c96a C906
03f0 HP
03f0:0024 KU-0316 Keyboard
03f0:134a Optical Mouse
03f0:0b2a Bluetooth
0461 Primax
0461:4d22 USB Optical Mouse
04f2 Chicony
04f2:b604 Integrated Camera
0c45 Microdia
0c45:6366 Webcam
5986 Acer
5986:2113 Integrated Camera
1bcf Sunplus
1bcf:2c6e Integrated Camera
0d8c C-Media
0d8c:0014 USB Audio Device
041e Creative
041e:30d3 Sound Blaster Play! 3
047f Plantronics
047f:c056 USB Audio
1532 Razer
1532:0220 DeathAdder
1532:011a BlackWidow
046a Cherry
046a:0023 Keyboard
04d9 Holtek
04d9:a09f Keyboard
1a86 QinHeng Electronics
1a86:7523 USB Serial
10c4 Silicon Labs
10c4:ea60 CP2102 USB to UART
0403 Future Technology Devices
0403:6001 FT232 Serial
067b Prolific
067b:2303 USB-Serial Controller
1a40 Terminus Technology
1a40:0101 USB 2.0 Hub
2109 VIA Labs
2109:3431 USB2.0 Hub
2109:0817 USB3.0 Hub
05e3 Genesys Logic
05e3:0608 Hub
05e3:0610 Hub
174c ASMedia
174c:55aa ASM1051 SATA 6Gb/s bridge
174c:3074 ASM1074 SuperSpeed hub
0b0d Sample storage
0b0d:5501 Sample USB drive
abcd Sample vendor
abcd:0001 Sample keyboard
abcd:0002 Sample stick
1a2b Sample lab
1a2b:1001 Sample archive drive
1f90 AuthenTec
1f90:2201 Sample security key
22aa Sample phone
22aa:0101 Sample phone
0781:556b Cruzer Edge
0781:5571 Cruzer Fit
090c:2000 USB DISK
13fe:6300 Flash Drive
058f:6366 Flash Card Reader
05ac:8510 FaceTime HD Camera
05ac:8289 Bluetooth USB Host Controller
045e:07b9 Microsoft Nano Transceiver
046d:c534 Unifying Receiver
0bda:b00a Realtek Bluetooth
8086 Intel
8086:0a2b Bluetooth
04e8:a020 Galaxy
2717 Xiaomi
2717:ff40 Mi/Redmi series
18d1 Google
18d1:4ee1 Nexus/Pixel
18d1:4ee7 Pixel
22b8 Motorola
22b8:2e76 Moto
0fce Sony
0fce:01b1 Xperia
12d1 Huawei
12d1:107e Android
19d2 ZTE
19d2:2000 Android
0489 Foxconn
0489:e0cd Bluetooth
0cf3 Qualcomm Atheros
0cf3:e005 Bluetooth
0a5c Broadcom
0a5c:21e8 BCM20702 Bluetooth
0b05 ASUSTek
0b05:17cb Broadcom Bluetooth
0b05:1825 Qualcomm Bluetooth
17ef Lenovo
17ef:608c Optical Mouse
17ef:6019 Keyboard
413c:3016 Optical Mouse
046d:c31d Keyboard
046d:c05a Optical Mouse
046d:c018 Optical Mouse
0781:5580 Extreme USB 3.0
0781:5595 Ultra Dual Drive USB-C
0951:1666 DataTraveler 100 G3
13fe:5200 Flash Drive
090c:1000 USB Flash Drive
`
