-- Fixed program. The task and the one-time chat marker arrive via stdin only.
use framework "AppKit"
use scripting additions

-- A long draft wraps the same prompt in an extra group as the editor grows.
on promptEditor(composer)
    tell application "System Events"
        set box to group 1 of composer
        if (count text areas of box) is 0 and (count groups of box) is 1 then set box to group 1 of box
        if (count text areas of box) is not 1 then error "Prompt unavailable"
        set fieldRef to text area 1 of box
        if description of fieldRef is not "Prompt" then error "Prompt unavailable"
        return fieldRef
    end tell
end promptEditor

-- Grok inserts a temporary notice before the composer. Leave the notice
-- alone and require the same single Prompt in the final group in either layout.
on grokComposer(panel)
    tell application "System Events"
        set total to count groups of panel
        if total is 2 then
            set notice to group 1 of panel
            if (count buttons of notice) is not 1 or description of button 1 of notice is not "Dismiss, closes automatically" then error "Prompt unavailable"
        else if total is not 1 then
            error "Prompt unavailable"
        end if
        return group 1 of group 1 of last group of panel
    end tell
end grokComposer

set raw to current application's NSFileHandle's fileHandleWithStandardInput()'s readDataToEndOfFile()
set payload to (current application's NSString's alloc()'s initWithData:raw encoding:4) as text
set targetApp to paragraph 1 of payload
set guardMarker to paragraph 2 of payload
set operation to paragraph 3 of payload
set modeName to word 1 of operation
set draftText to ""
set firstChar to (length of targetApp) + (length of guardMarker) + (length of operation) + 4
if firstChar ≤ (length of payload) then set draftText to text firstChar thru -1 of payload
set grok to targetApp is "Grok Bot"
set findingEditor to false
with timeout of 10 seconds
try
tell application "System Events"
    if not (exists application process targetApp) then return "closedApp"
    set proc to application process targetApp
    set originalPID to unix id of proc
    if POSIX path of (application file of proc as alias) is not "/Applications/" & targetApp & ".app" then return "open"
    set runningApp to current application's NSRunningApplication's runningApplicationWithProcessIdentifier:originalPID
    set launchedAt to runningApp's launchDate()
    if launchedAt is missing value then return "changed"
    set stamp to (current application's NSNumber's numberWithDouble:(launchedAt's timeIntervalSince1970()))'s stringValue()
    set instance to (originalPID as text) & " " & (stamp as text)
    if modeName is not "prepare" and operation is not (modeName & " " & instance) then return "changed"
    if (count windows of proc) is 0 then
        if modeName is "read" then return "waiting"
        return "closedApp"
    end if
    if (count windows of proc) is not 1 or unix id of proc is not originalPID then return "open"
    -- Preparation identifies only the process. Select the chat for the first
    -- time in the same invocation that stages the non-sensitive pairing code.
    if modeName is "prepare" then return "ready " & instance
    set findingEditor to (modeName is "pair" or modeName is "selected")
    -- During launch the app can expose navigation before its chat is selected.
    -- Wait only before the first edit. A missing chat later ends the operation.
    set chatUnavailable to "open"
    if findingEditor then set chatUnavailable to "loading"
    if grok then
        if bundle identifier of proc is not "com.anysphere.sand" then return "open"
        -- Electron can start with only the window exposed to System Events.
        if findingEditor and (exists attribute "AXManualAccessibility" of proc) then
            set value of attribute "AXManualAccessibility" of proc to true
        end if
        set base to group 1 of UI element 1 of group 1 of group 1 of group 1 of group 1 of group 1 of group 1 of window 1 of proc
        repeat 4 times
            if (count groups of base) is not 1 then exit repeat
            set base to group 1 of base
        end repeat
        if description of UI element 1 of group 1 of group 1 of group 2 of base is not "Grok Bot" then
            if modeName is not "pair" then return chatUnavailable
            -- Use only the dedicated Main Bot control, never a named conversation.
            set currentComposer to my grokComposer(group 2 of group 2 of group 2 of base)
            set currentPrompt to my promptEditor(currentComposer)
            set existingText to value of currentPrompt as text
            if existingText is not "" and existingText is not linefeed then return "draft"
            if not (exists (first button of group 2 of currentComposer whose description is "Start voice input")) then return "loading"
            set mainBot to button 1 of group 1 of group 1 of group 1 of group 1 of base
            if (description of mainBot as text) is not in {"Grok Bot, Main Bot", "Grok Bot, Main Bot, Unread activity"} then return "open"
            if (runningApp's isTerminated() as boolean) or unix id of proc is not originalPID or (count windows of proc) is not 1 then return "changed"
            if (value of currentPrompt as text) is not existingText then return "draft"
            perform action "AXPress" of mainBot
            return "selected"
        end if
        set main to group 2 of group 2 of base
        set composer to my grokComposer(group 2 of main)
        set editor to my promptEditor(composer)
    else
        if bundle identifier of proc is not "com.meta.endo" then return "open"
        set base to group 1 of UI element 1 of scroll area 1 of group 1 of group 1 of group 1 of group 1 of group 1 of window 1 of proc
        set chatLink to UI element 2 of group 3 of base
        if name of chatLink is not "Chat" or value of attribute "AXARIACurrent" of chatLink is not "page" then return chatUnavailable
        if (count text areas of base) is not 1 then return chatUnavailable
        set editor to text area 1 of base
        if name of editor is not "Message" then
            -- A project chat can also mark Chat as the current page. Go home once before pairing.
            if modeName is not "pair" or (name of editor as text) does not start with "Message in " then return chatUnavailable
            if (value of editor as text) is not "" then return "draft"
            repeat with controlButton in (every button of last group of base)
                if (name of controlButton as text) starts with "Stop" or (description of controlButton as text) starts with "Stop" then return "loading"
            end repeat
            if (runningApp's isTerminated() as boolean) or unix id of proc is not originalPID or (count windows of proc) is not 1 then return "changed"
            if (value of editor as text) is not "" or name of chatLink is not "Chat" then return "changed"
            perform action "AXPress" of chatLink
            return "selected"
        end if
        set threads to every group of group 4 of base whose name is "Chat thread"
        if (count threads) is not 1 then return chatUnavailable
        set threadUI to item 1 of threads
    end if
    if modeName is "selected" then set modeName to "pair"
    set findingEditor to false
    if guardMarker is not "" then
        if grok then
            set tailRow to group -2 of last group of group 1 of group 1 of group 1 of main
        else
            set tailRow to last group of group 1 of threadUI
        end if
        set itemsHere to entire contents of tailRow
        set fromBot to not grok
        set replyText to ""
        repeat with part in itemsHere
            if role of part is "AXStaticText" then
                set fragment to value of part as text
                if fragment is "Grok Bot" then set fromBot to true
                if fragment starts with guardMarker then set replyText to fragment
            end if
        end repeat
        if not fromBot or replyText is "" then return "waiting"
        if modeName is "read" then
            -- Don't accept a temporary ending while the composer shows a stop control.
            if grok then
                if not (exists (first button of group 2 of composer whose description is "Start voice input")) then return "waiting"
            else
                repeat with controlButton in (every button of last group of base)
                    if (name of controlButton as text) starts with "Stop" or (description of controlButton as text) starts with "Stop" then return "waiting"
                end repeat
            end if
            if (length of replyText) > 4200 then return "long"
            return "answer " & replyText
        end if
        set whiteSpace to current application's NSCharacterSet's whitespaceAndNewlineCharacterSet()
        set trimmed to (current application's NSString's stringWithString:replyText)'s stringByTrimmingCharactersInSet:whiteSpace
        considering case
            if (trimmed as text) is not guardMarker then return "changed"
        end considering
    end if
    set previous to value of editor as text
    if modeName is "discard" then
        if draftText is "" then return "changed"
        if not ((current application's NSString's stringWithString:previous)'s isEqualToString:draftText) then return "changed"
        if grok then
            set value of editor to linefeed
        else
            set value of editor to ""
        end if
        if grok then set editor to my promptEditor(composer)
        set remainingText to value of editor as text
        if remainingText is not "" and not (grok and remainingText is linefeed) then return "changed"
        return "discarded"
    end if
    if modeName is "commit" then
        if draftText is "" or not ((current application's NSString's stringWithString:previous)'s isEqualToString:draftText) then return "changed"
        if grok then
            set submit to first button of group 2 of composer whose description is "Send message"
        else
            set submit to first button of last group of base whose name is "Send"
        end if
        if (runningApp's isTerminated() as boolean) or unix id of proc is not originalPID or (count windows of proc) is not 1 then return "changed"
        if not ((current application's NSString's stringWithString:(value of editor as text))'s isEqualToString:draftText) then return "changed"
        if not (enabled of submit) then return "changed"
        perform action "AXPress" of submit
        return "sent"
    end if
    if previous is not "" and not (grok and previous is linefeed) then return "draft"
    if modeName is "check" then return "ready"
    if modeName is not "pair" and modeName is not "send" then return "changed"
    if draftText is "" then return "empty"
    if (runningApp's isTerminated() as boolean) or unix id of proc is not originalPID or (count windows of proc) is not 1 then return "changed"
    if not ((current application's NSString's stringWithString:(value of editor as text))'s isEqualToString:previous) then return "changed"
    set value of editor to draftText
    -- Both apps rebuild the composer when a draft appears. Resolve the button anew.
    repeat 12 times
        delay 0.3
        if (count windows of proc) is not 1 or unix id of proc is not originalPID then return "changed"
        set readyToSend to false
        try
            if grok then
                if description of UI element 1 of group 1 of group 1 of group 2 of base is not "Grok Bot" then return "changed"
                set submit to first button of group 2 of composer whose description is "Send message"
            else
                if name of editor is not "Message" or value of attribute "AXARIACurrent" of chatLink is not "page" then return "changed"
                set submit to first button of last group of base whose name is "Send"
            end if
            set readyToSend to enabled of submit
        end try
        if readyToSend then
            if grok then set editor to my promptEditor(composer)
            considering case
                if (value of editor as text) is not draftText then return "changed"
            end considering
            return "staged"
        end if
    end repeat
    return "changed"
end tell
on error errMessage number errNumber
    -- Only an absent editor before the first edit can be probed again.
    if findingEditor and (errNumber is -1728 or errNumber is -1719 or errMessage is "Prompt unavailable") then return "loading"
    -- A streaming reply may replace the row while it is read. Never retry a send.
    if modeName is "read" and (errNumber is -1728 or errNumber is -1719) then return "waiting"
    if errNumber is -1728 or errNumber is -1719 or errMessage is "Prompt unavailable" then return "changed"
    error "Chat unavailable" number errNumber
end try
end timeout
