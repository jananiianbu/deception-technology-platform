[Version]
Class=IEXPRESS
SEDVersion=3
[Options]
PackagePurpose=InstallApp
ShowInstallProgramWindow=1
HideExtractAnimation=0
UseLongFileName=1
InsideCompressed=0
CAB_FixedSize=0
CAB_ResvCodeSigning=0
RebootMode=N
InstallPrompt=Install Deception Technology Platform (All 12 Cyber Deception Modules)?
DisplayLicense=
FinishMessage=Installation complete! Launch Deception Technology from Desktop or Start Menu to open the Web UI.
TargetName=D:\PSGR\janani\dist\DeceptionTechnology-Setup.exe
FriendlyName=Deception Technology Platform Setup
AppLaunched=msiexec /i DeceptionTechnology-Setup.msi
PostInstallCmd=<None>
AdminQuietInstCmd=msiexec /i DeceptionTechnology-Setup.msi /qn
UserQuietInstCmd=msiexec /i DeceptionTechnology-Setup.msi /qn
SourceFiles=SourceFiles
[Strings]
FILE0="DeceptionTechnology-Setup.msi"
[SourceFiles]
SourceFiles0=D:\PSGR\janani\dist\
[SourceFiles0]
%FILE0%=
