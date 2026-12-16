# Independent synthetic values; never derived from native captures, even redacted.
function New-RepresentationProposalCases {
    if (-not ('WinSecProposalSynthetic.Profile' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
namespace WinSecProposalSynthetic {
 [Flags] public enum Profile : ushort {Any=0,Domain=1,Private=2,Public=4,NotApplicable=65535}
 [Flags] public enum FutureProfile : ushort {Any=0,Domain=1,Private=2,Public=4,Future=8,NotApplicable=65535}
 [Flags] public enum Overlap : ushort {None=0,A=1,B=2,AB=3,C=4}
 public enum Action : ushort {Allow=2,Block=4}
 public enum Alias : ushort {First=2,Second=2}
 public enum Wide : ulong {Huge=18446744073709551615UL}
 public enum CaseCollision : ushort {A=1,a=2}
}
'@
    }
    $cases=New-Object 'Collections.Generic.List[object]'
    foreach ($case in @(
        @{name='null';source='fwApplication';field='Package';record=[pscustomobject]@{Package=$null}},
        @{name='absent';source='fwRules';field='Service';record=[pscustomobject]@{}},
        @{name='false';source='fwProfiles';field='Enabled';record=[pscustomobject]@{Enabled=$false}},
        @{name='zero';source='fwProfiles';field='LogMaxSizeKilobytes';record=[pscustomobject]@{LogMaxSizeKilobytes=0}},
        @{name='empty-string';source='fwRules';field='RuleGroup';record=[pscustomobject]@{RuleGroup=''}},
        @{name='empty-array';source='fwPorts';field='LocalPort';record=[pscustomobject]@{LocalPort=@()}},
        @{name='scalar';source='fwPorts';field='LocalPort';record=[pscustomobject]@{LocalPort='49150'}},
        @{name='unit-array';source='fwPorts';field='LocalPort';record=[pscustomobject]@{LocalPort=@('49150')}},
        @{name='multi-array';source='fwPorts';field='LocalPort';record=[pscustomobject]@{LocalPort=@('49150','49151')}},
        @{name='null-member';source='fwPorts';field='LocalPort';record=[pscustomobject]@{LocalPort=@($null,'49150')}},
        @{name='uint64-max';source='fwProfiles';field='LogMaxSizeKilobytes';record=[pscustomobject]@{LogMaxSizeKilobytes=[uint64]::MaxValue}},
        @{name='int64-min';source='fwProfiles';field='LogMaxSizeKilobytes';record=[pscustomobject]@{LogMaxSizeKilobytes=[int64]::MinValue}},
        @{name='unknown-action';source='fwRules';field='Action';record=[pscustomobject]@{Action=[Enum]::ToObject([WinSecProposalSynthetic.Action],[uint16]99)}},
        @{name='known-action';source='fwRules';field='Action';record=[pscustomobject]@{Action=[WinSecProposalSynthetic.Action]::Allow}},
        @{name='unknown-literal-profile';source='fwRules';field='Profile';record=[pscustomobject]@{Profile='Domain, Future'}},
        @{name='literal-profile-array';source='fwRules';field='Profile';record=[pscustomobject]@{Profile=@('Domain','Private')}},
        @{name='unicode-control';source='fwRules';field='RuleGroup';record=[pscustomobject]@{RuleGroup=('SYNTHETIC'+[char]0+[char]233)}}
    )) {[void]$cases.Add($case)}
    foreach ($code in @(0,1,2,3,4,5,6,7,8,9,65535)) {
        [void]$cases.Add(@{name=('profile-'+$code);source='fwRules';field='Profile';record=[pscustomobject]@{Profile=[Enum]::ToObject([WinSecProposalSynthetic.Profile],[uint16]$code)}})
    }
    [void]$cases.Add(@{name='future-profile-declaration';source='fwRules';field='Profile';record=[pscustomobject]@{Profile=[Enum]::ToObject([WinSecProposalSynthetic.FutureProfile],[uint16]9)}})
    foreach ($code in @(3,5,7,9)) {
        [void]$cases.Add(@{name=('overlap-flags-'+$code);source='fwRules';field='Profile';record=[pscustomobject]@{Profile=[Enum]::ToObject([WinSecProposalSynthetic.Overlap],[uint16]$code)}})
    }
    return $cases.ToArray()
}
