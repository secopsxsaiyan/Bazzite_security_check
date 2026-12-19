// Security Check - one check, a page of the main window: what the check saw
// and each finding as a card, with what the fix changes, what it affects on
// Bazzite, its side effects and the manual steps. Every problem that counts
// (or was marked Expected) has a Fix | Expected | Ignore pill (ChoicePill);
// one Apply saves the Expected marks and then offers the fixes. The same
// page lists every problem of the check-up as "Review problems" (d.review;
// each card then names its check).
// finished({action: "apply", choices: {id: "fix"|"expected"|"ignore"|"none"}})
// or {action: "back"} answers; the root side keeps only ids it offered.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import "util.mjs" as Util

Item {
    id: page
    required property var input
    property string iconSource: ""
    readonly property string title: d.title || qsTr("Check")
    signal finished(var answer)
    signal cancelled()

    readonly property var d: input || ({})
    readonly property var findings: d.findings || []
    // The problems with a Fix | Expected | Ignore pill.
    readonly property var pills: findings.filter(function (f) { return f.pill === true })
    readonly property var fixable: findings.filter(function (f) { return f.fixable === true })
    property var choices: ({})
    // Problems marked Expected earlier whose "✓ Expected" was pressed.
    property var openedIds: ({})
    function count(what) { return pills.filter(function (f) { return choices[f.id] === what }).length }
    readonly property int nFix: count("fix")
    readonly property int nExpected: count("expected")

    Component.onCompleted: {
        var c = {}
        pills.forEach(function (f) {
            var v = f.choice || "ignore"
            if (v === "fix" && f.fixable !== true) v = "ignore"
            c[f.id] = v
        })
        choices = c
    }
    function choose(id, v) { var c = Object.assign({}, choices); c[id] = v; choices = c }
    function openExpected(id) {
        var o = Object.assign({}, openedIds); o[id] = true; openedIds = o
        choose(id, "none")
    }
    function apply() {
        var c = {}
        pills.forEach(function (f) { c[f.id] = choices[f.id] || "ignore" })
        finished({ "action": "apply", "choices": c })
    }
    function back() { finished({ "action": "back" }) }
    // Enter is the main button: Apply, or Back when nothing here can be chosen.
    function primary() { if (pills.length === 0) back(); else apply() }
    // Esc goes back to the list of checks, it does not end the run.
    function dismiss() { back() }
    function initialFocus() { return mainButton }

    // Scroll so that an item that got keyboard focus is in view.
    function reveal(item) { Util.reveal(flick, item, Kirigami.Units.gridUnit) }
    readonly property Item scrollArea: flick
    Connections {
        target: page.Window.window
        function onActiveFocusItemChanged() {
            var f = page.Window.activeFocusItem
            if (f && f.visualFocus === true && Util.within(f, flick.contentItem)) page.reveal(f)
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        PageHeader {
            title: page.d.title || qsTr("Check")
            subtitle: [page.d.area || "", page.d.summary || ""].filter(function (s) { return s !== "" }).join(" · ")
            leading: Kirigami.Icon {
                source: Util.stateIcon(page.d.state || "")
                width: Kirigami.Units.iconSizes.large; height: width
                Accessible.role: Accessible.Graphic
                Accessible.name: Util.stateName(page.d.state || "")
            }
        }

        QQC2.ScrollView {
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true

            Flickable {
                id: flick
                contentWidth: width
                contentHeight: content.implicitHeight + Kirigami.Units.gridUnit * 2
                boundsBehavior: Flickable.StopAtBounds

                ColumnLayout {
                    id: content
                    x: Kirigami.Units.gridUnit
                    y: Kirigami.Units.gridUnit
                    // Lines of text stay readable on a wide window.
                    width: Math.min(flick.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 48)
                    spacing: Kirigami.Units.largeSpacing

                    // ---- what the check saw -------------------------------
                    Section {
                        title: qsTr("What the check saw")
                        visible: (page.d.notes || []).length > 0
                        Repeater {
                            model: page.d.notes || []
                            delegate: RowLayout {
                                required property var modelData
                                Layout.fillWidth: true
                                spacing: Kirigami.Units.smallSpacing
                                Accessible.role: Accessible.ListItem
                                Accessible.name: String(modelData)
                                QQC2.Label { text: "•"; opacity: Util.dimLabel; Layout.alignment: Qt.AlignTop; Accessible.ignored: true }
                                QQC2.Label { Layout.fillWidth: true; wrapMode: Text.Wrap; textFormat: Text.PlainText; text: String(parent.modelData); Accessible.ignored: true }
                            }
                        }
                    }

                    // ---- findings -----------------------------------------
                    Section {
                        Layout.topMargin: (page.d.notes || []).length > 0 ? Kirigami.Units.smallSpacing : 0
                        title: page.findings.length > 0 ? qsTr("What it found (%1)").arg(page.findings.length) : qsTr("What it found")
                        QQC2.Label {
                            Layout.fillWidth: true; wrapMode: Text.Wrap
                            visible: page.findings.length === 0
                            opacity: Util.dimText
                            text: qsTr("Nothing to report.")
                        }
                        QQC2.Label {
                            Layout.fillWidth: true; wrapMode: Text.Wrap
                            visible: page.pills.length > 0
                            opacity: Util.dimText
                            text: qsTr("For each problem choose Fix, Expected (this is how you want it: it no longer counts) or Ignore (for now). Nothing changes until you press Apply.")
                        }
                    }

                    Repeater {
                        id: cards
                        model: page.findings
                        delegate: Rectangle {
                            id: card
                            required property var modelData
                            property alias choicePill: choicePill
                            readonly property var f: modelData
                            readonly property bool canFix: f.fixable === true
                            readonly property string choice: page.choices[f.id] || ""
                            readonly property bool on: f.pill === true && choice === "fix"
                            readonly property color tint: Util.sevColor(Kirigami.Theme, f.sev)
                            property bool manualOpen: false
                            Layout.fillWidth: true
                            implicitHeight: cardBody.implicitHeight + Kirigami.Units.largeSpacing * 2
                            radius: Kirigami.Units.cornerRadius
                            Kirigami.Theme.colorSet: Kirigami.Theme.View
                            Kirigami.Theme.inherit: false
                            // Selection is a soft tint of the whole card; the
                            // severity strip on the left never changes.
                            color: on ? Kirigami.ColorUtils.tintWithAlpha(Kirigami.Theme.backgroundColor, Kirigami.Theme.highlightColor, 0.12)
                                      : Kirigami.Theme.backgroundColor
                            border.width: 1
                            border.color: on ? Kirigami.ColorUtils.tintWithAlpha(Kirigami.Theme.backgroundColor, Kirigami.Theme.highlightColor, 0.55)
                                             : Kirigami.ColorUtils.tintWithAlpha(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.2)
                            // The card is not named itself: its title is its
                            // one heading (below), said once and found with
                            // heading navigation.

                            Rectangle {
                                id: strip
                                anchors.left: parent.left; anchors.top: parent.top; anchors.bottom: parent.bottom
                                anchors.margins: Kirigami.Units.smallSpacing
                                width: Kirigami.Units.smallSpacing
                                radius: width / 2
                                color: card.tint
                            }

                            ColumnLayout {
                                id: cardBody
                                anchors.left: strip.right; anchors.right: parent.right; anchors.top: parent.top
                                anchors.leftMargin: Kirigami.Units.largeSpacing
                                anchors.rightMargin: Kirigami.Units.largeSpacing
                                anchors.topMargin: Kirigami.Units.largeSpacing
                                spacing: Kirigami.Units.largeSpacing

                                // ---- title, severity ----------------------
                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: Kirigami.Units.smallSpacing
                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 0
                                        QQC2.Label {
                                            Layout.fillWidth: true; wrapMode: Text.Wrap; textFormat: Text.PlainText
                                            font.weight: Font.DemiBold; text: card.f.title || ""
                                            // The card's one heading: the title as it is shown
                                            // (plain text, so spoken as it is, "<" and "&" too).
                                            Accessible.role: Accessible.Heading
                                            Accessible.name: text
                                        }
                                        QQC2.Label {
                                            Layout.fillWidth: true; wrapMode: Text.Wrap; textFormat: Text.PlainText
                                            visible: text !== ""
                                            opacity: Util.dimLabel
                                            text: [card.f.check || "", card.f.status || ""].filter(function (s) { return s !== "" }).join(" · ")
                                        }
                                    }
                                    StatusChip {
                                        Layout.alignment: Qt.AlignTop
                                        sev: card.f.sev || "info"
                                    }
                                }

                                // ---- what changed since it was marked Expected
                                RowLayout {
                                    Layout.fillWidth: true
                                    visible: !!card.f.changed
                                    spacing: Kirigami.Units.smallSpacing
                                    Kirigami.Icon {
                                        Layout.alignment: Qt.AlignTop
                                        source: "data-warning"
                                        implicitWidth: Kirigami.Units.iconSizes.small; implicitHeight: implicitWidth
                                        Accessible.ignored: true
                                    }
                                    QQC2.Label {
                                        Layout.fillWidth: true; wrapMode: Text.Wrap; textFormat: Text.PlainText
                                        text: card.f.changed || ""
                                        color: Util.ink(Kirigami.Theme, Kirigami.Theme.neutralTextColor)
                                    }
                                }

                                // ---- Fix | Expected | Ignore ---------------
                                RowLayout {
                                    Layout.fillWidth: true
                                    visible: card.f.pill === true
                                    spacing: Kirigami.Units.largeSpacing
                                    ChoicePill {
                                        id: choicePill
                                        Layout.alignment: Qt.AlignTop
                                        title: card.f.title || ""
                                        choice: card.choice
                                        canFix: card.canFix
                                        collapsed: card.f.expected === true && page.openedIds[card.f.id] !== true
                                        onChosen: function (c) { page.choose(card.f.id, c) }
                                        onOpened: {
                                            page.openExpected(card.f.id)
                                            Qt.callLater(choicePill.focusFirst)
                                        }
                                    }
                                    QQC2.Label {
                                        Layout.fillWidth: true; wrapMode: Text.Wrap; textFormat: Text.PlainText
                                        Layout.alignment: Qt.AlignVCenter
                                        opacity: Util.dimText
                                        visible: !choicePill.collapsed
                                        text: card.choice === "fix" ? qsTr("Its fix is shown with its commands before it runs.")
                                            : card.choice === "expected" ? qsTr("Saved as Expected: it no longer counts, unless it gets worse.")
                                            : card.choice === "ignore" ? qsTr("Nothing now; it counts and comes back at the next check-up.")
                                            : qsTr("Not chosen: Apply removes its Expected mark, and it counts again.")
                                    }
                                }

                                NowAfter {
                                    now: card.f.now || ""
                                    after: card.f.after || ""
                                    afterLabel: card.f.after_label || ""
                                }

                                // ---- description: the first lines, the rest on request
                                ExpandableText { text: card.f.detail || ""; flickable: flick }

                                AffectsList { model: card.f.affects || [] }

                                WarningsBox { warnings: card.f.warnings || [] }

                                // ---- how to fix it yourself: closed until asked for
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    visible: !!card.f.manual
                                    spacing: Kirigami.Units.smallSpacing
                                    QQC2.Button {
                                        flat: true
                                        // Its icon lines up with the text above: the style keeps
                                        // about this much room left of the icon of a flat button
                                        // (and says so nowhere: its leftPadding is 0).
                                        Layout.leftMargin: -Kirigami.Units.smallSpacing * 1.5
                                        onActiveFocusChanged: if (activeFocus && visualFocus) page.reveal(this)
                                        text: qsTr("How to fix it yourself")
                                        // One such button per finding: which one it is.
                                        Accessible.name: Util.fill(qsTr("How to fix it yourself: %1"), [card.f.title || ""])
                                        icon.name: card.manualOpen ? "go-down" : "go-next"
                                        // The steps open below the button: bring them into view.
                                        onClicked: { card.manualOpen = !card.manualOpen; steps.justOpened = card.manualOpen }
                                        Accessible.description: card.manualOpen ? qsTr("Hides the manual steps") : qsTr("Shows the manual steps")
                                    }
                                    CodeBlock {
                                        id: steps
                                        // Set by the button; the scroll waits for the layout to give the block its height.
                                        property bool justOpened: false
                                        onHeightChanged: if (justOpened && height > 0) { justOpened = false; page.reveal(steps) }
                                        visible: card.manualOpen; text: card.f.manual || ""; flickable: flick
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        FooterBar {
            hint: page.pills.length > 0
                ? qsTr("%1 to fix, %2 Expected. Each fix is shown again with its exact commands, and runs only when you press Apply there.").arg(page.nFix).arg(page.nExpected)
                : ""
            // Back is the main button only when nothing can be chosen here.
            QQC2.Button { visible: page.pills.length > 0; text: qsTr("Back"); icon.name: "go-previous"; onClicked: page.back() }
            PrimaryButton {
                id: mainButton
                text: page.pills.length > 0 ? qsTr("Apply") : qsTr("Back")
                icon.name: page.pills.length > 0 ? "dialog-ok-apply" : "go-previous"
                onClicked: page.primary()
            }
        }
    }
}
