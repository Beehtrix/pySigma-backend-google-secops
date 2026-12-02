from functools import lru_cache

# TODO: Add mappings/transformations for LogonType to Authentication.Mechanism enum conversion for logon events


@lru_cache(maxsize=128)
def get_field_mappings() -> dict[str, dict[str, str]]:
    return {
        "common": {
            "AccessMask": "target.process.access_mask",
            "User": "user",
            "Image": "file_path",
            "GrandparentImage": "file_path",
            "GrandparentProcessId": "process_id",
            "ParentImage": "file_path",
            "ProcessId": "process_id",
            "ParentProcessId": "process_id",
            "SourceHostname": "principal.hostname",
            "DestinationHostname": "target.hostname",
            "EventID": "metadata.product_event_type",
            "Provider_Name": "metadata.product_name",
            "ServiceName": "target.process.file.names",
            "ServiceFileName": "file_path",
            "AccountName": "user",
            "SubjectUserName": "principal.user.userid",
            "SubjectDomainName": "domain",
            "TargetUserName": "target.user.userid",
            "TargetDomainName": "domain",
            "IpAddress": "ip",
            "IpPort": "principal.port",
            "WorkstationName": "hostname",
            "Hostname": "hostname",
            "ComputerName": "hostname",
            "Hashes": "hash",
            "md5": "hash",
            "sha1": "hash",
            "sha256": "hash",
            "sha512": "hash",
            "imphash": "hash",
        },
        "process": {
            "CommandLine": "target.process.command_line",
            "CurrentDirectory": "target.process.file.full_path",
            "Image": "target.process.file.full_path",
            "GrandparentCommandLine": "principal.process.parent_process.command_line",
            "OriginalFileName": "target.process.file.names",
            "ParentImage": "principal.process.file.full_path",
            "ParentCommandLine": "principal.process.command_line",
            "ProcessGuid": "target.process.product_specific_process_id",
            "ProcessId": "target.process.pid",
            "ParentProcessImage": "principal.process.file.full_path",
            "ParentProcessCommandLine": "principal.process.command_line",
            "ParentProcessId": "principal.process.pid",
            "ParentProcessGuid": "principal.process.product_specific_process_id",
            "ParentUser": "principal.user.userid",
            "IntegrityLevel": "target.process.integrity_level_rid",
            "User": "target.user.userid",
        },
        "network": {
            "SourceIp": "principal.ip",
            "DestinationIp": "target.ip",
            "SourcePort": "principal.port",
            "DestinationPort": "target.port",
            "Protocol": "network.ip_protocol",
            "Image": "principal.process.file.full_path",
            "Initiated": "network.direction",
            "User": "principal.user.userid",
            "DestinationHostname": "target.hostname",
            "SourceHostname": "principal.hostname",
            "QueryName": "network.dns.questions.name",
            "QueryResults": "network.dns.answers.data",
            "QueryStatus": "network.dns.response_code",
        },
        "file": {
            "TargetFilename": "target.file.names",
            "Image": "target.process.file.full_path",
            "ObjectName": "target.file.full_path",
            "OldName": "target.file.names",
            "NewName": "target.file.names",
            "OriginalFileName": "target.file.names",
        },
        "authentication": {
            "TargetUserName": "target.user.userid",
            "SubjectUserName": "principal.user.user_display_name",
            "TargetOutboundUserName": "target.user.userid",
            "TargetUserSid": "target.user.windows_sid",
            "TargetServerName": "target.hostname",
            "WorkstationName": "principal.hostname",
            "IpAddress": "principal.ip",
            "IpPort": "principal.port",
            "LogonGuid": "principal.user.product_object_id",
        },
        "registry": {
            "TargetObject": "target.registry.registry_key",
            "Details": "target.registry.registry_value_data",
            "EventType": "metadata.event_type",
            "Image": "principal.process.file.full_path",
            "ProcessId": "principal.process.pid",
            "User": "principal.user.userid",
            "ObjectName": "target.registry.registry_key",
            "ObjectValueName": "target.registry.registry_value_name",
            "NewName": "target.registry.registry_key",
        },
        "dns": {
            "QueryName": "network.dns.questions.name",
            "QueryResults": "network.dns.answers.data",
            "QueryStatus": "network.dns.response_code",
            "record_type": "network.dns.questions.type",
            "answers": "network.dns.answers.name",
        },
    }


enum_mappings = {
    "network.direction": {  # From Initiated sysmon field
        "Inbound": "INBOUND",
        "Outbound": "OUTBOUND",
        "Broadcast": "BROADCAST",
        "true": "OUTBOUND",
        "false": "INBOUND",
    }
}


# The values of Sysmon's `EventType` field on registry events, and the UDM `metadata.event_type` each one becomes.
# `ConvertSysmonRegistryEventTypeTransformation` (`transformations.py`) uses it, and only for rules whose field
# mappings include the `registry` group, because that group maps `EventType` to `metadata.event_type` (#49). The keys
# are in lower case: Sigma compares strings without regard to case.
#
# Google's WINDOWS_SYSMON parser page, "Field mapping reference: Event Identifier to Event Type"
# (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon, read 2026-12-01), row 12:
# "If the Message log field value matches the regular expression pattern CreateKey|CreateValue then, the
# metadata.event_type UDM field is set to REGISTRY_CREATION. Else if the Message log field value matches the regular
# expression pattern DeleteKey|DeleteValue then, the target.resource.name UDM field is set to REGISTRY_DELETION.
# Else, the target.resource.name UDM field is set to REGISTRY_MODIFICATION." (The last two sentences name
# `target.resource.name`; this reads all three as `metadata.event_type`, like the registry categories in
# `event_types.py`.) Rows 13 and 14 are "REGISTRY_MODIFICATION". That page names only the four Create and Delete
# words, and so does nothing else it links to.
#
# UNVERIFIED: `setvalue` and `renamekey`. No source names them. Google's page gives "Else" (anything that is not one
# of the four words) for REGISTRY_MODIFICATION, and event IDs 13 and 14, which Microsoft's Sysmon page
# (https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) calls "RegistryEvent (Value Set)" and
# "RegistryEvent (Key and Value Rename)", for the same type. Microsoft's page doesn't give the `EventType` words.
# Only SigmaHQ's rules use these two spellings.
sysmon_registry_event_types = {
    "createkey": "REGISTRY_CREATION",
    "createvalue": "REGISTRY_CREATION",
    "deletekey": "REGISTRY_DELETION",
    "deletevalue": "REGISTRY_DELETION",
    "setvalue": "REGISTRY_MODIFICATION",
    "renamekey": "REGISTRY_MODIFICATION",
}
