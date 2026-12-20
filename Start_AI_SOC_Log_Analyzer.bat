@echo off
setlocal
cd /d "%~dp0"
for %%F in (.venv\Scripts\python.exe app.py src\analyzer.py models\random_forest.joblib models\isolation_forest.joblib models\kmeans.joblib templates\main.html reports\final_test_results.json reports\random_forest_validation.json reports\isolation_forest_validation.json) do (
 if not exist "%%F" (
  echo Missing required file: %%F
  pause
  exit /b 1
 )
)
set OMP_NUM_THREADS=2
set OPENBLAS_NUM_THREADS=2
echo Open http://127.0.0.1:5050 after startup. Press Ctrl+C to stop.
".venv\Scripts\python.exe" app.py
if errorlevel 1 (
 echo Startup failed. Check dependencies and port 5050.
 pause
 exit /b 1
)

