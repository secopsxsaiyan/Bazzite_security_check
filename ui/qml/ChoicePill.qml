// Security Check - what to do with one problem: a pill of three segments,
// Fix | Expected | Ignore, one of them chosen (like radio buttons).
//   Fix       its fix runs (shown with its commands first); greyed out when
//             there is no automatic fix
//   Expected  saved: from now on it does not count, but is still listed
//   Ignore    nothing now; it counts and comes back at the next check-up
// A problem marked Expected in an earlier check-up shows only "✓ Expected"
// ("collapsed"); pressing it opens the three segments with none chosen.
// Each segment is said as "Fix: <title>" (and so on), so a screen reader -
// and the tests - can tell the pills of a page apart. Space chooses the
// segment with the keyboard focus, Left and Right move between them (and
// choose), and the pill is one stop for Tab. The colours follow StatusChip:
// a soft fill and a frame in the tint, the words in the text colour.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import "util.mjs" as Util

Item {
    id: pill
    implicitWidth: row.implicitWidth
    implicitHeight: row.implicitHeight
    // The problem's title, for the names of the segments.
    property string title: ""
    // fix | expected | ignore | none (an Expected one opened, not chosen yet)
    property string choice: "ignore"
    property bool canFix: true
    property bool collapsed: false
    signal chosen(string choice)
    signal opened()

    readonly property var keys: ["fix", "expected", "ignore"]
    // The segment Tab stops at: the chosen one, else the first that can be used.
    readonly property string tabKey: keys.indexOf(choice) >= 0 && (choice !== "fix" || canFix) ? choice
                                   : canFix ? "fix" : "expected"
    function segment(key) { return segments.itemAt(keys.indexOf(key)) }
    // The control that takes the keyboard focus for this pill.
    readonly property Item focusItem: collapsed ? expectedOnly : segment(tabKey)
    function focusFirst() { var s = segment(tabKey); if (s) s.forceActiveFocus(Qt.TabFocusReason) }
    function tint(key) {
        return key === "fix" ? Kirigami.Theme.highlightColor
             : key === "expected" ? Kirigami.Theme.positiveTextColor
             : Kirigami.Theme.textColor
    }
    function label(key) {
        return key === "fix" ? qsTr("Fix") : key === "expected" ? qsTr("Expected") : qsTr("Ignore")
    }
    function step(from, by) {
        for (var n = keys.indexOf(from) + by; n >= 0 && n < keys.length; n += by)
            if (keys[n] !== "fix" || canFix) {
                // The focus first: the segment it leaves is then no longer
                // the one Tab stops at.
                segment(keys[n]).forceActiveFocus(Qt.TabFocusReason)
                pill.chosen(keys[n])
                return
            }
    }

    // A disabled control gets no hover, so the greyed-out Fix cannot show
    // its own tooltip: the pill watches the pointer and shows it instead.
    HoverHandler { id: pillHover }
    QQC2.ToolTip {
        readonly property Item fixSeg: segments.count > 0 && !pill.canFix && !pill.collapsed ? pill.segment("fix") : null
        parent: fixSeg ? fixSeg : pill
        visible: fixSeg !== null && pillHover.hovered
                 && fixSeg.contains(fixSeg.mapFromItem(pill, pillHover.point.position.x, pillHover.point.position.y))
        delay: Kirigami.Units.toolTipDelay
        text: qsTr("There is no automatic fix; see how to fix it yourself.")
    }

    // The frame of the three segments together.
    Rectangle {
        anchors.fill: row
        visible: !pill.collapsed
        radius: height / 2
        color: "transparent"
        border.color: Qt.alpha(Kirigami.Theme.textColor, 0.3)
    }

    RowLayout {
        id: row
        anchors.fill: parent
        spacing: 0

        // ---- collapsed: marked Expected earlier ------------------------------
        QQC2.AbstractButton {
            id: expectedOnly
            visible: pill.collapsed
            hoverEnabled: true
            focusPolicy: Qt.StrongFocus
            leftPadding: Kirigami.Units.largeSpacing; rightPadding: Kirigami.Units.largeSpacing
            topPadding: Kirigami.Units.smallSpacing; bottomPadding: Kirigami.Units.smallSpacing
            text: qsTr("✓ Expected")
            Accessible.role: Accessible.Button
            Accessible.name: Util.fill(qsTr("Expected, change: %1"), [pill.title])
            Accessible.description: qsTr("Marked Expected in an earlier check-up. Opens Fix, Expected and Ignore.")
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            QQC2.ToolTip.text: qsTr("Marked Expected: it does not count. Press to change.")
            onClicked: pill.opened()
            contentItem: QQC2.Label {
                text: expectedOnly.text; textFormat: Text.PlainText
                font.weight: Font.DemiBold; color: Kirigami.Theme.textColor
                horizontalAlignment: Text.AlignHCenter
                Accessible.ignored: true
            }
            background: Rectangle {
                radius: height / 2
                readonly property color t: pill.tint("expected")
                color: Qt.alpha(t, expectedOnly.down ? 0.4 : expectedOnly.hovered ? 0.3 : 0.2)
                border.color: Qt.alpha(t, 0.7)
                FocusRing { target: expectedOnly; cornerRadius: parent.radius }
            }
        }

        // ---- Fix | Expected | Ignore -----------------------------------------
        Repeater {
            id: segments
            model: pill.collapsed ? [] : pill.keys
            delegate: QQC2.AbstractButton {
                id: seg
                required property string modelData
                required property int index
                readonly property bool on: pill.choice === modelData
                readonly property color tint: pill.tint(modelData)
                readonly property bool first: index === 0
                readonly property bool last: index === pill.keys.length - 1
                enabled: modelData !== "fix" || pill.canFix
                hoverEnabled: true
                // A radio button: Space chooses it, and choosing it again keeps it.
                checkable: true
                checked: on
                // One choice event per change, only when the segment turns
                // on: choosing the segment that is already the choice (which
                // turns it off for a moment) sends none.
                onToggled: {
                    if (seg.checked && !seg.on)
                        pill.chosen(modelData)
                    checked = Qt.binding(function () { return seg.on })
                }
                focusPolicy: modelData === pill.tabKey ? Qt.StrongFocus : Qt.ClickFocus
                Keys.onRightPressed: pill.step(modelData, mirrored ? -1 : 1)
                Keys.onLeftPressed: pill.step(modelData, mirrored ? 1 : -1)
                leftPadding: Kirigami.Units.largeSpacing; rightPadding: Kirigami.Units.largeSpacing
                topPadding: Kirigami.Units.smallSpacing; bottomPadding: Kirigami.Units.smallSpacing
                // The three segments alike wide (as wide as the longest needs).
                Layout.preferredWidth: Math.max(implicitWidth, Kirigami.Units.gridUnit * 5)
                text: pill.label(modelData)
                Accessible.role: Accessible.RadioButton
                Accessible.name: Util.fill(qsTr("%1: %2"), [pill.label(modelData), pill.title])
                Accessible.description: modelData === "fix" ? (enabled ? qsTr("Its fix is shown with its commands before it runs.") : qsTr("There is no automatic fix; see how to fix it yourself."))
                                      : modelData === "expected" ? qsTr("It no longer counts, now and in later check-ups, unless it gets worse.")
                                      : qsTr("Nothing now; it counts and comes back at the next check-up.")
                Accessible.onPressAction: if (enabled) pill.chosen(modelData)
                // (The greyed-out Fix: the pill shows its tooltip, above.)
                QQC2.ToolTip.visible: hovered && enabled
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                QQC2.ToolTip.text: Accessible.description
                contentItem: QQC2.Label {
                    text: (seg.on ? "✓ " : "") + seg.text
                    textFormat: Text.PlainText
                    font.weight: seg.on ? Font.DemiBold : Font.Normal
                    color: Kirigami.Theme.textColor
                    opacity: seg.enabled ? 1 : Util.dimMark
                    horizontalAlignment: Text.AlignHCenter
                    Accessible.ignored: true
                }
                background: Item {
                    // The chosen segment is a pill inside the frame of the whole.
                    Rectangle {
                        anchors.fill: parent
                        anchors.margins: 2
                        radius: height / 2
                        color: seg.on ? Qt.alpha(seg.tint, seg.down ? 0.45 : seg.hovered ? 0.36 : 0.28)
                             : seg.hovered && seg.enabled ? Qt.alpha(Kirigami.Theme.textColor, 0.08) : "transparent"
                        border.color: seg.on ? Qt.alpha(seg.tint, 0.45) : "transparent"
                    }
                    FocusRing { target: seg; cornerRadius: height / 2 }
                }
            }
        }
    }
}
