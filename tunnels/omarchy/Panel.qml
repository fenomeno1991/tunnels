import QtQuick
import QtQuick.Layouts
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Tunnels bar widget: the bar icon shows whether any tunnel is up, the popup
// lists WireGuard profiles (from NetworkManager) and remembered OneConnect
// gateways, each with its own state, so several can be up at once. All state
// comes from `tunnels status --json`. Every action goes through
// `tunnels up|down --terminal`: WireGuard runs straight through nmcli, while
// OneConnect opens a terminal because sudo needs somewhere to ask for the
// password and the browser login prints progress there.
Panel {
  id: root
  moduleName: "io.github.fenomeno1991.tunnels"
  ipcTarget: "io.github.fenomeno1991.tunnels"
  // Own the IpcHandler so it can also expose up/down
  // (e.g. `omarchy-shell io.github.fenomeno1991.tunnels up vdc`).
  manageIpc: false

  property string vpnState: "disconnected"  // "connected" | "connecting" | "disconnected"
  property int connectedCount: 0
  property var tunnels: []                  // [{type, name, state}], WireGuard first
  property var last: null                   // {type, name} of the last tunnel connected
  // "type:name" of tunnels connected from here, so the row reads
  // "Connecting…" before the CLI process shows up in the next status poll.
  property var pending: ({})
  property string addressText: ""

  // Cursor over the tunnel rows; index tunnels.length is the address field.
  property bool cursorActive: false
  property int selectedIndex: -1

  readonly property var wireguardTunnels: tunnels.filter(t => t.type === "wireguard")
  readonly property var oneconnectTunnels: tunnels.filter(t => t.type === "oneconnect")
  readonly property var activeTunnels: tunnels.filter(t => t.state === "connected")
  readonly property bool connected: vpnState === "connected"
  readonly property bool connecting: vpnState === "connecting" || Object.keys(pending).length > 0
  readonly property string icon: connected ? "󰌋" : "󰌆"
  readonly property color dim: Qt.darker(barForeground, 1.4)
  readonly property color hoverFill: bar ? Style.hoverFillFor(bar.foreground, Commons.Color.accent) : "transparent"
  readonly property color selectedFill: bar ? Style.selectedFillFor(bar.foreground, Commons.Color.accent) : "transparent"

  readonly property string heroMeta: {
    if (connectedCount > 1) return connectedCount + " connected"
    if (connected) return "Connected" + (activeTunnels.length ? " · " + activeTunnels[0].name : "")
    if (connecting) {
      var busy = tunnels.filter(t => isBusy(t))
      return "Connecting" + (busy.length ? " · " + busy[0].name : "…")
    }
    return "Disconnected"
  }

  function keyOf(t) { return t.type + ":" + t.name }
  function isBusy(t) { return t.state === "connecting" || (t.state === "disconnected" && pending[keyOf(t)] === true) }

  function cli(args) {
    // Login shell so ~/.local/bin is on PATH; args stay separate argv entries.
    return ["bash", "-lc", 'exec tunnels "$@"', "tunnels"].concat(args)
  }

  function refresh() {
    if (!statusProc.running) statusProc.running = true
  }

  function updateStatus(raw) {
    var data
    try { data = JSON.parse(String(raw || "")) } catch (e) { return }
    vpnState = data.state || "disconnected"
    connectedCount = data.connected || 0
    tunnels = data.tunnels || []
    last = data.last || null
    var next = {}
    for (var k in pending) {
      var t = tunnels.find(x => keyOf(x) === k)
      if (t && t.state === "disconnected") next[k] = true
    }
    pending = next
    if (selectedIndex > tunnels.length) selectedIndex = tunnels.length
  }

  function run(args) {
    if (actionProc.running) return
    actionProc.command = cli(args)
    actionProc.running = true
  }

  // Anything that may open a window must be detached from the shell: a
  // terminal started under a Process never shows up.
  function launch(args) {
    console.log("tunnels: launching", JSON.stringify(cli(args)))
    Quickshell.execDetached(cli(args))
  }

  function up(t) {
    if (!t || !t.name) return
    var next = Object.assign({}, pending)
    next[keyOf(t)] = true
    pending = next
    pendingTimer.restart()
    launch(["up", "--terminal", t.name])
    // OneConnect opens a terminal; WireGuard updates right here in the list
    if (t.type !== "wireguard") close()
    else refresh()
  }

  function down(t) {
    launch(["down", "--terminal", t.name])
    if (t.type !== "wireguard") close()
  }

  function downAll() {
    var needsTerminal = tunnels.some(t => t.type !== "wireguard" && (t.state !== "disconnected" || isBusy(t)))
    pending = ({})
    launch(["down", "--terminal"])
    if (needsTerminal) close()
  }

  function upByName(name) {
    name = String(name || "").trim()
    if (name === "") {
      if (last) up(last)
      return
    }
    up(tunnels.find(t => t.name === name) || { type: "oneconnect", name: name })
  }

  function downByName(name) {
    name = String(name || "").trim()
    if (name === "") { downAll(); return }
    down(tunnels.find(t => t.name === name) || { type: "oneconnect", name: name })
  }

  // Opens the desktop file chooser; the CLI imports the picked .conf files
  // into NetworkManager and reports back with a notification.
  function importWireguard() {
    close()
    launch(["import"])
  }

  function forget(t) {
    if (t.type === "oneconnect") run(["forget", t.name])
  }

  function toggleConnection() {
    if (connected || connecting) downAll()
    else if (last) up(last)
    else focusAddress()
  }

  function activateRow(t) {
    if (t.state !== "disconnected" || isBusy(t)) down(t)
    else up(t)
  }

  function submitAddress() {
    if (addressText.trim() === "") return
    var server = addressText.trim()
    addressText = ""
    up({ type: "oneconnect", name: server })
  }

  function focusAddress() {
    cursorActive = true
    selectedIndex = tunnels.length
    addressField.forceActiveFocus()
  }

  function moveCursor(dy) {
    if (!cursorActive) {
      cursorActive = true
      selectedIndex = dy < 0 ? tunnels.length : 0
    } else {
      selectedIndex = Math.max(0, Math.min(tunnels.length, selectedIndex + dy))
    }
    if (selectedIndex === tunnels.length) addressField.forceActiveFocus()
  }

  onOpenedChanged: {
    if (opened) {
      refresh()
      cursorActive = false
      selectedIndex = -1
      addressText = ""
    }
  }

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  IpcHandler {
    target: root.ipcTarget

    function open(): void { root.open() }
    function close(): void { root.close() }
    function show(): void { root.open() }
    function hide(): void { root.close() }
    function toggle(): void { root.toggle() }
    // Not connect/disconnect: those names are taken by QObject itself
    function up(name: string): void { root.upByName(name) }
    function down(name: string): void { root.downByName(name) }
    function importConfig(): void { root.importWireguard() }
  }

  Process {
    id: statusProc
    command: root.cli(["status", "--json"])
    stdout: StdioCollector { waitForEnd: true; onStreamFinished: root.updateStatus(text) }
  }

  Process {
    id: actionProc
    onExited: root.refresh()
  }

  Timer {
    interval: root.opened || root.connecting ? 1500 : 3000
    running: true
    repeat: true
    triggeredOnStart: true
    onTriggered: root.refresh()
  }

  // Gives up on the optimistic state if the terminal was closed before the
  // CLI got going (e.g. sudo cancelled).
  Timer {
    id: pendingTimer
    interval: 15000
    onTriggered: root.pending = ({})
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.icon
    tooltipText: ""
    onPressed: function(b) { root.toggle() }

    SequentialAnimation on opacity {
      running: root.connecting && !root.connected
      loops: Animation.Infinite
      alwaysRunToEnd: true
      NumberAnimation { from: 1.0; to: 0.4; duration: 700; easing.type: Easing.InOutSine }
      NumberAnimation { from: 0.4; to: 1.0; duration: 700; easing.type: Easing.InOutSine }
    }
  }

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: keyCatcher
    contentWidth: panel.fittedContentWidth(Style.space(340))
    contentHeight: panel.fittedContentHeight(column.implicitHeight)

    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      onMoveRequested: function(dx, dy) { if (dy !== 0) root.moveCursor(dy) }
      onActivateRequested: {
        if (root.cursorActive && root.selectedIndex >= 0 && root.selectedIndex < root.tunnels.length)
          root.activateRow(root.tunnels[root.selectedIndex])
      }
      onDeleteRequested: {
        if (root.cursorActive && root.selectedIndex >= 0 && root.selectedIndex < root.tunnels.length)
          root.forget(root.tunnels[root.selectedIndex])
      }
      onCloseRequested: root.close()
      onTabRequested: function(direction) { root.switchPanel(direction) }
      onTextKey: function(t) {
        if (t === "a" || t === "A") root.focusAddress()
        else if (t === "r" || t === "R") root.refresh()
      }

      Column {
        id: column
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        spacing: Style.space(12)

        // ---------- Hero: icon · state · all on/off ----------
        Item {
          width: parent.width
          implicitHeight: Math.max(heroIcon.implicitHeight, heroLabels.implicitHeight, powerSwitch.implicitHeight)

          Text {
            id: heroIcon
            textFormat: Text.PlainText
            text: root.icon
            color: root.bar.foreground
            font.family: root.bar.fontFamily
            font.pixelSize: Style.font.display
            opacity: root.connected ? 1.0 : 0.5
            anchors.left: parent.left
            anchors.verticalCenter: parent.verticalCenter
          }

          ToggleSwitch {
            id: powerSwitch
            checked: root.connected || root.connecting
            foreground: root.bar.foreground
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            onToggled: root.toggleConnection()

            PanelToolTip {
              visible: powerSwitch.containsMouse
              text: root.connected || root.connecting
                ? (root.connectedCount > 1 ? "Disconnect all" : "Disconnect")
                : (root.last ? "Connect to " + root.last.name : "Add a gateway below")
              fontFamily: root.bar.fontFamily
            }
          }

          Column {
            id: heroLabels
            anchors.left: heroIcon.right
            anchors.leftMargin: Style.space(14)
            anchors.right: powerSwitch.left
            anchors.rightMargin: Style.space(12)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(2)

            Text {
              textFormat: Text.PlainText
              text: "Tunnels"
              color: root.bar.foreground
              font.family: root.bar.fontFamily
              font.pixelSize: Style.font.title
              font.bold: true
              elide: Text.ElideRight
              width: parent.width
            }

            Text {
              textFormat: Text.PlainText
              text: root.heroMeta.toUpperCase()
              color: root.dim
              font.family: root.bar.fontFamily
              font.pixelSize: Style.font.caption
              font.bold: true
              font.letterSpacing: 1.2
              elide: Text.ElideRight
              width: parent.width
            }
          }
        }

        PanelSeparator {
          foreground: root.bar.foreground
        }

        // ---------- WireGuard profiles (NetworkManager) ----------
        Column {
          width: parent.width
          spacing: Style.space(6)

          Item {
            width: parent.width
            implicitHeight: Math.max(wgHeader.implicitHeight, importButton.implicitHeight)

            PanelSectionHeader {
              id: wgHeader
              anchors.left: parent.left
              anchors.verticalCenter: parent.verticalCenter
              text: "WIREGUARD"
              foreground: root.bar.foreground
              fontFamily: root.bar.fontFamily
            }

            PanelActionButton {
              id: importButton
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              iconText: "󰐕"
              tooltipText: "Import WireGuard config"
              foreground: root.bar.foreground
              fontFamily: root.bar.fontFamily
              onClicked: root.importWireguard()
            }
          }

          Text {
            visible: root.wireguardTunnels.length === 0
            textFormat: Text.PlainText
            text: "No WireGuard tunnels. Import a .conf with +."
            color: root.dim
            font.family: root.bar.fontFamily
            font.pixelSize: Style.font.bodySmall
          }

          Repeater {
            model: root.wireguardTunnels
            TunnelRow {
              required property var modelData
              required property int index
              width: parent.width
              tunnel: modelData
              rowIndex: index
            }
          }
        }

        // ---------- Remembered OneConnect gateways ----------
        Column {
          width: parent.width
          spacing: Style.space(6)

          PanelSectionHeader {
            text: "ONECONNECT"
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
          }

          Text {
            visible: root.oneconnectTunnels.length === 0
            textFormat: Text.PlainText
            text: "No gateways yet. Add one below."
            color: root.dim
            font.family: root.bar.fontFamily
            font.pixelSize: Style.font.bodySmall
          }

          Repeater {
            model: root.oneconnectTunnels
            TunnelRow {
              required property var modelData
              required property int index
              width: parent.width
              tunnel: modelData
              rowIndex: root.wireguardTunnels.length + index
            }
          }
        }

        // ---------- New gateway address ----------
        Item {
          width: parent.width
          implicitHeight: addressField.implicitHeight

          TextField {
            id: addressField
            anchors.left: parent.left
            anchors.right: addButton.left
            anchors.rightMargin: Style.space(6)
            anchors.verticalCenter: parent.verticalCenter
            placeholderText: "Add OneConnect gateway"
            font.family: Style.font.family
            font.pixelSize: Style.font.body
            foreground: root.bar.foreground
            horizontalPadding: Style.spacing.controlGap
            verticalPadding: Style.spacing.controlPaddingY
            hasCursor: root.cursorActive && root.selectedIndex === root.tunnels.length && !activeFocus
            text: root.addressText

            onTextChanged: if (text !== root.addressText) root.addressText = text
            onAccepted: root.submitAddress()
            onActiveFocusChanged: if (activeFocus) { root.cursorActive = true; root.selectedIndex = root.tunnels.length }
            Keys.onEscapePressed: root.close()
            Keys.onUpPressed: {
              if (root.tunnels.length === 0) return
              root.selectedIndex = root.tunnels.length - 1
              keyCatcher.forceActiveFocus()
            }
          }

          PanelActionButton {
            id: addButton
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            enabled: root.addressText.trim() !== ""
            iconText: "󰄬"
            tooltipText: "Connect"
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            onClicked: root.submitAddress()
          }
        }
      }
    }
  }

  component TunnelRow: CursorSurface {
    id: row
    property var tunnel: ({})
    property int rowIndex: -1

    readonly property bool isActive: tunnel.state === "connected"
    readonly property bool isPending: root.isBusy(tunnel)
    readonly property bool isSelected: root.cursorActive && root.selectedIndex === rowIndex
    readonly property bool canForget: tunnel.type === "oneconnect" && !isActive && !isPending

    readonly property string statusText: {
      if (isActive) return "Connected"
      if (isPending) return "Connecting…"
      if (root.last && root.last.type === tunnel.type && root.last.name === tunnel.name) return "Last used"
      return ""
    }

    hasCursor: isSelected
    current: isActive
    foreground: root.bar.foreground
    fill: root.hoverFill
    currentFill: root.selectedFill
    implicitHeight: rowBody.implicitHeight

    MouseArea {
      anchors.fill: parent
      hoverEnabled: true
      acceptedButtons: Qt.LeftButton
      cursorShape: Qt.PointingHandCursor
      onContainsMouseChanged: if (containsMouse) { root.cursorActive = true; root.selectedIndex = row.rowIndex }
      onClicked: root.activateRow(row.tunnel)
    }

    Item {
      id: rowBody
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.top: parent.top
      anchors.leftMargin: Style.space(10)
      anchors.rightMargin: Style.space(10)
      implicitHeight: Math.max(rowIcon.implicitHeight, rowInfo.implicitHeight, forgetButton.implicitHeight) + Style.spacing.rowPaddingX

      Text {
        id: rowIcon
        textFormat: Text.PlainText
        text: row.isActive ? "󰌋" : "󰌆"
        color: row.isActive || row.isPending ? root.bar.foreground : Qt.darker(root.bar.foreground, 1.5)
        font.family: root.bar.fontFamily
        font.pixelSize: Style.font.title
        anchors.left: parent.left
        anchors.verticalCenter: parent.verticalCenter
      }

      Column {
        id: rowInfo
        spacing: Style.space(1)
        anchors.left: rowIcon.right
        anchors.leftMargin: Style.space(10)
        anchors.right: forgetButton.left
        anchors.rightMargin: Style.space(8)
        anchors.verticalCenter: parent.verticalCenter

        Text {
          textFormat: Text.PlainText
          text: row.tunnel.name || ""
          color: root.bar.foreground
          font.family: root.bar.fontFamily
          font.pixelSize: Style.font.body
          elide: Text.ElideRight
          width: parent.width
        }

        Text {
          textFormat: Text.PlainText
          text: row.statusText
          visible: text !== ""
          height: visible ? implicitHeight : 0
          color: row.isActive || row.isPending ? root.bar.foreground : root.dim
          font.family: root.bar.fontFamily
          font.pixelSize: Style.font.caption
          elide: Text.ElideRight
          width: parent.width
        }
      }

      // A connected (or connecting) tunnel always shows its own disconnect
      // button, so with several up each one is closed on its own. Otherwise
      // the slot holds forget, which only shows under the cursor like Wi-Fi's
      // forget network; WireGuard profiles live in NetworkManager, so they
      // aren't forgotten here.
      PanelActionButton {
        id: forgetButton
        readonly property bool disconnects: row.isActive || row.isPending
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        opacity: disconnects || (row.isSelected && row.canForget) ? 1 : 0
        enabled: opacity > 0
        iconText: disconnects ? "󰅖" : "󰅙"
        tooltipText: disconnects ? "Disconnect " + (row.tunnel.name || "") : "Forget gateway"
        foreground: root.bar.foreground
        hoverColor: root.bar.urgent
        fontFamily: root.bar.fontFamily
        onClicked: disconnects ? root.down(row.tunnel) : root.forget(row.tunnel)
      }
    }
  }
}
