@echo off
rem ===========================================================================
rem run_all.cmd - the consolidated Vordr test gate.
rem
rem Stages:
rem   redteam    build dbg, then run every fault-injection case; each must kill
rem              the process with a 0xFADExx fail-fast code (iat: raw AV).
rem              Skipped with --quick.
rem   build      release build via build.cmd strict (framecheck FATALs gate it)
rem   selftest   bin\vordr.exe selftest must print "all self-tests passed"
rem   roundtrip  builds a PROBE_IO binary (a plain release refuses the path-taking
rem              verbs), then runs the headless probes: seedtest -> atgen -> zitest
rem              -> phtest -> secscan -> secfreedup -> lktest -> tmptest -> fztest ->
rem              trtest -> vfuzz -> fuzzzip -> jfuzz -> bktest -> mactest -> rbtest ->
rem              xctest -> reload -> cowrite -> attfuzz -> zexcap -> healthkat ->
rem              pkat -> kdfparam -> vaultexportkat -> vaultexpattkat
rem
rem Usage: tests\run_all.cmd [--quick]
rem Exit:  0 = all stages passed, 1 = at least one FAIL (see the summary table).
rem Run from a VS x64 tools prompt (ml64/link on PATH), like build.cmd.
rem ===========================================================================
setlocal enabledelayedexpansion
cd /d "%~dp0.."

set QUICK=0
if /i "%1"=="--quick" set QUICK=1

set R_REDTEAM=skip
set R_BUILD=FAIL
set R_SELFTEST=FAIL
set R_ROUNDTRIP=FAIL
set T_REDTEAM=-
set T_BUILD=-
set T_SELFTEST=-
set T_ROUNDTRIP=-

rem A running build may prevent linking. Let the build fail normally and
rem leave that instance alone.
set "VORDR_TEST_HKCU="
for /f %%i in ('powershell -NoProfile -Command "[guid]::NewGuid().ToString()"') do set "VORDR_TEST_HKCU=run-%%i"
if not defined VORDR_TEST_HKCU exit /b 1
set "WORK=%TEMP%\vordr_runall\%VORDR_TEST_HKCU%"
mkdir "%WORK%" || exit /b 1
set "TEMP=%WORK%"
set "TMP=%WORK%"
echo Test files and logs in "%WORK%"

rem ---------------------------------------------------------------- redteam --
if "%QUICK%"=="1" goto :s_build
call :now T0
echo === stage: redteam (dbg build + fault injection) ===
call .\build.cmd dbg strict > "%WORK%\build_dbg.log" 2>&1
if errorlevel 1 (
    echo   dbg build FAILED - see %WORK%\build_dbg.log
    set R_REDTEAM=FAIL
    goto :s_build
)
set R_REDTEAM=PASS
rem Each case must end with ITS OWN fail-fast code (not just any 0xFADExxxx), and
rem `crash` must be contained: 0xC0000409 plus a breadcrumb naming the fault.
python tests\redteam.py bin\vordr.exe > "%WORK%\redteam.log" 2>&1
if errorlevel 1 (
    findstr /c:"FAIL" "%WORK%\redteam.log"
    set R_REDTEAM=FAIL
) else (
    for /f "tokens=*" %%l in ('findstr /c:"redteam:" "%WORK%\redteam.log"') do echo   %%l
)
call :now T1
set /a T_REDTEAM=!T1!-!T0!

rem ------------------------------------------------------------------ build --
:s_build
call :now T0
echo === stage: build (release, strict framecheck) ===
call .\build.cmd release strict > "%WORK%\build_rel.log" 2>&1
if errorlevel 1 (
    echo   release build FAILED - see %WORK%\build_rel.log
    goto :summary
)
set R_BUILD=PASS
call :now T1
set /a T_BUILD=!T1!-!T0!

rem --------------------------------------------------------------- selftest --
call :now T0
echo === stage: selftest ===
bin\vordr.exe selftest > "%WORK%\selftest.log" 2>&1
if errorlevel 1 (
    echo   selftest FAILED - see %WORK%\selftest.log
    goto :roundtrip_done
)
findstr /c:"all self-tests passed" "%WORK%\selftest.log" >nul || (
    echo   selftest output missing the pass banner - FAIL
    goto :roundtrip_done
)
set R_SELFTEST=PASS
call :now T1
set /a T_SELFTEST=!T1!-!T0!

rem -------------------------------------------------------------- roundtrip --
call :now T0
echo === stage: roundtrip (seedtest / atgen / zitest / phtest / secscan / secfreedup / tmptest / fztest / trtest / vfuzz / fuzzzip / jfuzz / bktest / mactest / rbtest / sysitemkat / vexselkat / c9kat / vimpkat / vimpattkat / xctest / reload / attfuzz / zexcap / zexname / convcap / healthkat / pkat / kdfparam / vaultexportkat / vaultexpattkat / zexselkat / attovfkat / vattcolkat / polkat / tpmkat / pinkat / secdeskkat) ===
set RT=PASS

rem --- data-loss guard: the RELEASE binary (still in bin\ from the build stage)
rem     must REFUSE any path-taking diagnostic and touch no file on disk ---------
del "%WORK%\guard.vault" >nul 2>nul
bin\vordr.exe seedtest "%WORK%\guard.vault" > "%WORK%\guard.log" 2>&1
if not errorlevel 1 ( echo   release-guard: FAIL ^(release accepted a path verb^) & set RT=FAIL )
if exist "%WORK%\guard.vault" ( echo   release-guard: FAIL ^(path verb created a file^) & set RT=FAIL )
if "!RT!"=="PASS" echo   release-guard: path-taking verbs refused in release - ok

rem --- the path-taking probes are diagnostics-only; build a PROBE_IO binary to
rem     exercise them (a plain release build refuses them, verified above) --------
call .\build.cmd probeio strict > "%WORK%\build_probeio.log" 2>&1
if errorlevel 1 ( echo   probeio build FAILED - see %WORK%\build_probeio.log & set RT=FAIL & goto :roundtrip_publish )

bin\vordr.exe seedtest "%WORK%\rt.vault" > "%WORK%\seedtest.log" 2>&1
if errorlevel 1 ( echo   seedtest: FAIL ^(exit !errorlevel!^) & set RT=FAIL )

bin\vordr.exe atgen "%WORK%\rt.zip" > "%WORK%\atgen.log" 2>&1
if errorlevel 1 ( echo   atgen: FAIL ^(exit !errorlevel!^) & set RT=FAIL )

rem layoutkat builds the real vault window and checks its geometry at four sizes,
rem then runs savefail and guardkat in it (save/reload/lock/export guards).
rem 0xE0F2 (57586) means no interactive desktop - a build server, not a bug.
bin\vordr.exe layoutkat "%WORK%\rt.vault" > "%WORK%\layoutkat.log" 2>&1
set /a LKC=!errorlevel!
if !LKC! equ 0 (
    for /f "tokens=*" %%l in ('findstr /c:"measured" "%WORK%\layoutkat.log"') do echo   %%l
    echo   layoutkat: dialog geometry clean - ok
    for /f "tokens=*" %%l in ('findstr /c:"guardkat:" /c:"mutations:" "%WORK%\layoutkat.log"') do echo   %%l
) else if !LKC! equ 57586 (
    echo   layoutkat: SKIP ^(no interactive desktop^)
) else (
    echo   layoutkat: FAIL ^(exit !LKC!^) - see %WORK%\layoutkat.log
    findstr /c:"[LAYOUT]" /c:"FAIL" "%WORK%\layoutkat.log"
    set RT=FAIL
)

rem guitest drives a real, ISOLATED instance from outside (tests\lib\gui.psm1):
rem HKCU remapped to a scratch key, a seeded vault, no hotkey/TPM/secure desktop.
rem Input limits, lock-while-a-modal-is-open, what a lock wipes, the scrollbar.
powershell -NoProfile -ExecutionPolicy Bypass -File tests\guitest.ps1 > "%WORK%\guitest.log" 2>&1
if errorlevel 1 (
    echo   guitest: FAIL - see %WORK%\guitest.log
    findstr /c:"FAIL" "%WORK%\guitest.log"
    set RT=FAIL
) else (
    for /f "tokens=*" %%l in ('findstr /c:"guitest:" /c:"SKIP" "%WORK%\guitest.log"') do echo   %%l
)

if "!RT!"=="PASS" (
    bin\vordr.exe zitest "%WORK%\rt.vault" "%WORK%\rt.zip" > "%WORK%\zitest.log" 2>&1
    set "ZN=!errorlevel!"
    set "ZI_OK=0"
    if !ZN! geq 1 if !ZN! lss 57344 set "ZI_OK=1"
    if "!ZI_OK!"=="1" (
        echo   zitest: imported !ZN! entries - ok
    ) else (
        echo   zitest: FAIL ^(exit !ZN!^)
        set RT=FAIL
    )
)

bin\vordr.exe phtest > "%WORK%\phtest.log" 2>&1
if not "!errorlevel!"=="1" ( echo   phtest: FAIL ^(exit !errorlevel!, expected 1^) & set RT=FAIL )

bin\vordr.exe secscan > "%WORK%\secscan.log" 2>&1
if not "!errorlevel!"=="0" ( echo   secscan: FAIL ^(exit !errorlevel!, secret residue after wipe^) & set RT=FAIL )

bin\vordr.exe secfreedup > "%WORK%\secfreedup.log" 2>&1
if not "!errorlevel!"=="0" ( echo   secfreedup: FAIL ^(exit !errorlevel!, secmem_free not double-free-safe^) & set RT=FAIL )

bin\vordr.exe lktest > "%WORK%\lktest.log" 2>&1
if not "!errorlevel!"=="0" ( echo   lktest: FAIL ^(exit !errorlevel!, VirtualLock failure detection^) & set RT=FAIL )

bin\vordr.exe tmptest > "%WORK%\tmptest.log" 2>&1
if not "!errorlevel!"=="0" ( echo   tmptest: FAIL ^(exit !errorlevel!, temp file not wiped+deleted^) & set RT=FAIL )

bin\vordr.exe fztest > "%WORK%\fztest.log" 2>&1
if not "!errorlevel!"=="0" ( echo   fztest: FAIL ^(exit !errorlevel!, fuzzy scoring KAT^) & set RT=FAIL )

bin\vordr.exe trtest > "%WORK%\trtest.log" 2>&1
if not "!errorlevel!"=="0" ( echo   trtest: FAIL ^(exit !errorlevel!, trash timestamp/threshold KAT^) & set RT=FAIL )

bin\vordr.exe vfuzz > "%WORK%\vfuzz.log" 2>&1
if not "!errorlevel!"=="0" ( echo   vfuzz: FAIL ^(exit !errorlevel!, vault parser fuzzer crashed^) & set RT=FAIL )

bin\vordr.exe fuzzzip > "%WORK%\fuzzzip.log" 2>&1
if not "!errorlevel!"=="0" ( echo   fuzzzip: FAIL ^(exit !errorlevel!, zip-import parser fuzzer crashed^) & set RT=FAIL )

bin\vordr.exe jfuzz > "%WORK%\jfuzz.log" 2>&1
if not "!errorlevel!"=="0" ( echo   jfuzz: FAIL ^(exit !errorlevel!, decrypted-json parser fuzzer crashed/hung^) & set RT=FAIL )

bin\vordr.exe bktest "%WORK%\bk.vault" > "%WORK%\bktest.log" 2>&1
if not "!errorlevel!"=="0" ( echo   bktest: FAIL ^(exit !errorlevel!, atomic-save/backup rotation^) & set RT=FAIL )

bin\vordr.exe mactest "%WORK%\mac.vault" > "%WORK%\mactest.log" 2>&1
if not "!errorlevel!"=="0" ( echo   mactest: FAIL ^(exit !errorlevel!, full-file MAC tamper detection^) & set RT=FAIL )

bin\vordr.exe rbtest "%WORK%\rb.vault" > "%WORK%\rbtest.log" 2>&1
if not "!errorlevel!"=="0" ( echo   rbtest: FAIL ^(exit !errorlevel!, anti-rollback detection^) & set RT=FAIL )

bin\vordr.exe sysitemkat "%WORK%\si.vault" > "%WORK%\sysitemkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   sysitemkat: FAIL ^(exit !errorlevel!, system item hidden/round-trip^) & set RT=FAIL )

bin\vordr.exe vexselkat "%WORK%\vs.vault" > "%WORK%\vexselkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   vexselkat: FAIL ^(exit !errorlevel!, .vordr export selection / master untouched^) & set RT=FAIL )

bin\vordr.exe c9kat "%WORK%\c9.vault" > "%WORK%\c9kat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   c9kat: FAIL ^(exit !errorlevel!, C9 re-verify interval/grace/escalation^) & set RT=FAIL )

bin\vordr.exe vimpkat "%WORK%\vi.vault" > "%WORK%\vimpkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   vimpkat: FAIL ^(exit !errorlevel!, .vordr import foreign-read/selection^) & set RT=FAIL )
bin\vordr.exe vimpattkat "%WORK%\via.vault" > "%WORK%\vimpattkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   vimpattkat: FAIL ^(exit !errorlevel!, own attachments lost on import/merge^) & set RT=FAIL )

bin\vordr.exe xctest "%WORK%\xc.vault" > "%WORK%\xctest.log" 2>&1
if not "!errorlevel!"=="0" ( echo   xctest: FAIL ^(exit !errorlevel!, external-change detection^) & set RT=FAIL )

bin\vordr.exe reload "%WORK%\rl.vault" > "%WORK%\reload.log" 2>&1
if not "!errorlevel!"=="0" ( echo   reload: FAIL ^(exit !errorlevel!, vault_reload refresh^) & set RT=FAIL )

bin\vordr.exe cowrite "%WORK%\cw.vault" > "%WORK%\cowrite.log" 2>&1
if not "!errorlevel!"=="0" ( echo   cowrite: FAIL ^(exit !errorlevel!, write-lock exclusivity^) & set RT=FAIL )

bin\vordr.exe attfuzz > "%WORK%\attfuzz.log" 2>&1
if not "!errorlevel!"=="0" ( echo   attfuzz: FAIL ^(exit !errorlevel!, attach_index_build fuzz^) & set RT=FAIL )

bin\vordr.exe zexcap > "%WORK%\zexcap.log" 2>&1
if not "!errorlevel!"=="0" ( echo   zexcap: FAIL ^(exit !errorlevel!, zip-export central-dir cap OOB^) & set RT=FAIL )

bin\vordr.exe zexname > "%WORK%\zexname.log" 2>&1
if not "!errorlevel!"=="0" ( echo   zexname: FAIL ^(exit !errorlevel!, attachment filename leaked into a cleartext ZIP member name^) & set RT=FAIL )

bin\vordr.exe convcap > "%WORK%\convcap.log" 2>&1
if not "!errorlevel!"=="0" ( echo   convcap: FAIL ^(exit !errorlevel!, an over-long field value would be stored EMPTY^) & set RT=FAIL )

bin\vordr.exe healthkat > "%WORK%\healthkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   healthkat: FAIL ^(exit !errorlevel!, vault-health analysis counts^) & set RT=FAIL )

bin\vordr.exe pkat > "%WORK%\pkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   pkat: FAIL ^(exit !errorlevel!, parallel fail-closed KAT gate^) & set RT=FAIL )








bin\vordr.exe kdfparam > "%WORK%\kdfparam.log" 2>&1
if not "!errorlevel!"=="0" ( echo   kdfparam: FAIL ^(exit !errorlevel!, pre-auth KDF-param DoS guard^) & set RT=FAIL )










bin\vordr.exe vaultexportkat "%WORK%\ve.vault" > "%WORK%\vaultexportkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   vaultexportkat: FAIL ^(exit !errorlevel!, M6 vault export/merge round-trip^) & set RT=FAIL )

bin\vordr.exe vaultexpattkat "%WORK%\vea.vault" > "%WORK%\vaultexpattkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   vaultexpattkat: FAIL ^(exit !errorlevel!, M6 attachment carry^) & set RT=FAIL )

bin\vordr.exe zexselkat > "%WORK%\zexselkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   zexselkat: FAIL ^(exit !errorlevel!, VDR-04 selective ZIP attachment filter^) & set RT=FAIL )

bin\vordr.exe attovfkat > "%WORK%\attovfkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   attovfkat: FAIL ^(exit !errorlevel!, VDR-02 attachment overflow/cap guard^) & set RT=FAIL )

bin\vordr.exe vattcolkat "%WORK%\vattcol.vault" > "%WORK%\vattcolkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   vattcolkat: FAIL ^(exit !errorlevel!, VDR-19 VATT tag-collision retry^) & set RT=FAIL )

bin\vordr.exe polkat > "%WORK%\polkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   polkat: FAIL ^(exit !errorlevel!, VDR-09/VDR-23 registry policy + cfg_in_set^) & set RT=FAIL )

bin\vordr.exe tpmkat > "%WORK%\tpmkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   tpmkat: FAIL ^(exit !errorlevel!, VDR-10 TPM OAEP v2 label + cleanup^) & set RT=FAIL )

bin\vordr.exe pinkat > "%WORK%\pinkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   pinkat: FAIL ^(exit !errorlevel!, PIN length + trivial-pattern grading^) & set RT=FAIL )

bin\vordr.exe gpukat > "%WORK%\gpukat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   gpukat: FAIL ^(exit !errorlevel!, D3D11 cs_5_0 21.4 backdrop + cache^) & set RT=FAIL )

bin\vordr.exe secdeskkat > "%WORK%\secdeskkat.log" 2>&1
if not "!errorlevel!"=="0" ( echo   secdeskkat: FAIL ^(exit !errorlevel!, VDR-13 secure-desktop fallback/orphan^) & set RT=FAIL )

:roundtrip_publish
where python >nul 2>&1
if not errorlevel 1 (
    python tests\verify_persistence.py --exe bin\vordr.exe > "%WORK%\persistence.log" 2>&1
    if errorlevel 1 (
        echo   persistence regressions: FAIL - see %WORK%\persistence.log
        powershell -NoProfile -Command "Get-Content -LiteralPath '%WORK%\persistence.log' -Tail 20"
        set RT=FAIL
    ) else (
        echo   persistence regressions: PASS
    )
    rem the vault format read by a reader that shares no code with Vordr: its own
    rem RFC 9106 Argon2id, every region tamper-checked, a fresh nonce per save
    python tests\verify_vault.py bin\vordr.exe > "%WORK%\verify_vault.log" 2>&1
    if errorlevel 1 (
        echo   verify_vault: FAIL - see %WORK%\verify_vault.log
        rem the tail, not only lines saying FAIL: a crash or a missing module says
        rem neither, and the CI log then showed nothing at all
        powershell -NoProfile -Command "Get-Content -LiteralPath '%WORK%\verify_vault.log' -Tail 15"
        set RT=FAIL
    ) else (
        for /f "tokens=*" %%l in ('findstr /c:"verify_vault:" "%WORK%\verify_vault.log"') do echo   %%l
    )
    rem vaults written by the released v0.2.3, frozen: they must keep opening
    python tests\compattest.py bin\vordr.exe > "%WORK%\compattest.log" 2>&1
    if errorlevel 1 (
        echo   compattest: FAIL - see %WORK%\compattest.log
        rem the tail, not only lines saying FAIL: a crash or a missing module says
        rem neither, and the CI log then showed nothing at all
        powershell -NoProfile -Command "Get-Content -LiteralPath '%WORK%\compattest.log' -Tail 15"
        set RT=FAIL
    ) else (
        for /f "tokens=*" %%l in ('findstr /c:"compattest:" "%WORK%\compattest.log"') do echo   %%l
    )
)
set R_ROUNDTRIP=!RT!
call :now T1
set /a T_ROUNDTRIP=!T1!-!T0!
:roundtrip_done

rem ------------------------------------------------------- cryptodiff (python) --
rem Independent, external verification of the crypto primitives: recompute every
rem primitive with Python stdlib + a self-validating pure-Python AES-GCM and
rem against the published FIPS/RFC/NIST vectors, then diff vordr's kat-report.
rem Skipped (not failed) if python is unavailable, so the gate still runs without it.
call :now T0
echo === stage: cryptodiff (independent python reference) ===
where python >nul 2>&1
if errorlevel 1 (
    echo   cryptodiff: SKIP ^(python not found on PATH^)
    set R_CRYPTODIFF=skip
) else (
    python tests\verify_crypto.py --exe bin\vordr.exe > "%WORK%\cryptodiff.log" 2>&1
    if errorlevel 1 (
        echo   cryptodiff: FAIL - see %WORK%\cryptodiff.log
        set R_CRYPTODIFF=FAIL
    ) else (
        for /f "tokens=*" %%l in ('findstr /c:"RESULT:" "%WORK%\cryptodiff.log"') do echo   %%l
        set R_CRYPTODIFF=PASS
    )
)
call :now T1
set /a T_CRYPTODIFF=!T1!-!T0!

rem --- restore a clean RELEASE binary in bin\ (roundtrip left a PROBE_IO build,
rem     which exposes the path-taking verbs - never leave that as the artifact) --
if "%R_BUILD%"=="PASS" (
    call .\build.cmd release strict > "%WORK%\build_restore.log" 2>&1
    if errorlevel 1 (
        echo   restore release build FAILED - see %WORK%\build_restore.log
        set R_BUILD=FAIL
    )
)


rem --- 6. installer -----------------------------------------------------------
rem Build the MSI and verify it.  This runs LAST, after the release binary has
rem been restored above, so the package wraps the same bytes the gate would
rem publish - never the PROBE_IO build the roundtrip stage leaves behind.
rem
rem It is a stage because two upgrade faults reached a live install while these
rem checks existed but were manual: Upgrade.Attributes using 0x1 where the
rem Inclusive bits are 0x100/0x200, and FindRelatedProducts missing from
rem InstallUISequence.  Both produced logs that read as success.  verify_msi.ps1
rem COSTS the package through Windows Installer instead of only reading rows
rem back, which is what makes the component conditions testable at all; an
rem administrative install (msiexec /a) sees none of it.
rem
rem Skipped, not failed, where makecab is missing - the same way cryptodiff skips
rem without python.
call :now T0
echo === stage: installer (MSI build + verify) ===
where makecab >nul 2>&1
if errorlevel 1 (
    echo   installer: SKIP ^(makecab not found on PATH^)
    set R_INSTALLER=skip
    goto :installer_done
)
if not "%R_BUILD%"=="PASS" (
    echo   installer: SKIP ^(no release binary to wrap^)
    set R_INSTALLER=skip
    goto :installer_done
)
set HAS_CLANG=0
where clang >nul 2>&1 && set HAS_CLANG=1
if exist "C:\Program Files\LLVM\bin\clang.exe" set HAS_CLANG=1
if "!HAS_CLANG!"=="1" (
    call .\build_arm64.cmd release > "%WORK%\build_arm64.log" 2>&1
    if errorlevel 1 (
        echo   installer: FAIL ^(build_arm64.cmd release^) - see %WORK%\build_arm64.log
        powershell -NoProfile -Command "Get-Content -LiteralPath '%WORK%\build_arm64.log' -Tail 20"
        set R_INSTALLER=FAIL
        goto :installer_done
    )
) else (
    echo   installer: SKIP ^(clang/LLVM not found - refusing to wrap stale ARM64 binary^)
    set R_INSTALLER=skip
    goto :installer_done
)
del bin\vordr-*.msi >nul 2>nul
powershell -ExecutionPolicy Bypass -NoProfile -File tools\make_msi.ps1 > "%WORK%\msi_build.log" 2>&1
if errorlevel 1 (
    echo   installer: FAIL ^(make_msi.ps1^) - see %WORK%\msi_build.log
    powershell -NoProfile -Command "Get-Content -LiteralPath '%WORK%\msi_build.log' -Tail 20"
    set R_INSTALLER=FAIL
    goto :installer_done
)
set MSIPATH=
for %%f in (bin\vordr-*.msi) do set MSIPATH=%%f
if "!MSIPATH!"=="" (
    echo   installer: FAIL ^(make_msi.ps1 produced no .msi^)
    set R_INSTALLER=FAIL
    goto :installer_done
)
powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify_msi.ps1 -Msi "!MSIPATH!" > "%WORK%\msi_verify.log" 2>&1
if errorlevel 1 (
    echo   installer: FAIL ^(verify_msi.ps1^) - see %WORK%\msi_verify.log
    findstr /c:"FAIL:" "%WORK%\msi_verify.log"
    set R_INSTALLER=FAIL
) else (
    for /f "tokens=*" %%l in ('findstr /c:"policy values" /c:"file assoc" /c:"upgrade " "%WORK%\msi_verify.log"') do echo   %%l
    echo   installer: !MSIPATH! built and verified - ok
    set R_INSTALLER=PASS
)
:installer_done
call :now T1
set /a T_INSTALLER=!T1!-!T0!

rem ---------------------------------------------------------------- summary --
:summary
echo.
rem Only remove this run's CLI scratch key. The GUI harness owns its own keys.
reg delete "HKCU\Software\VordrGuiTest\%VORDR_TEST_HKCU%" /f >nul 2>&1
echo ============ run_all summary ============
echo   stage        result   seconds
echo   redteam      %R_REDTEAM%     %T_REDTEAM%
echo   build        %R_BUILD%     %T_BUILD%
echo   selftest     %R_SELFTEST%     %T_SELFTEST%
echo   roundtrip    %R_ROUNDTRIP%     %T_ROUNDTRIP%
echo   cryptodiff   %R_CRYPTODIFF%     %T_CRYPTODIFF%
echo   installer    %R_INSTALLER%     %T_INSTALLER%
echo =========================================

set EXITC=0
if not "%R_BUILD%"=="PASS" set EXITC=1
if not "%R_SELFTEST%"=="PASS" set EXITC=1
if not "%R_ROUNDTRIP%"=="PASS" set EXITC=1
if not "%R_REDTEAM%"=="PASS" if not "%R_REDTEAM%"=="skip" set EXITC=1
if not "%R_CRYPTODIFF%"=="PASS" if not "%R_CRYPTODIFF%"=="skip" set EXITC=1
if not "%R_INSTALLER%"=="PASS" if not "%R_INSTALLER%"=="skip" set EXITC=1
if "%EXITC%"=="0" ( echo ALL STAGES PASSED ) else ( echo RUN FAILED )
exit /b %EXITC%

rem :now <var> - unix-epoch seconds into %1 (one powershell spawn per call)
:now
for /f %%t in ('powershell -noprofile -command "[DateTimeOffset]::Now.ToUnixTimeSeconds()"') do set %1=%%t
goto :eof
