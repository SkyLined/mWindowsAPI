from mWindowsSDK import *;
from mWindowsSDK.mKernel32 import oKernel32DLL;
from .fu0ResumeForThreadHandleAndGetCurrentCount import fu0ResumeForThreadHandleAndGetCurrentCount;
from .foh0OpenForThreadIdAndDesiredAccess import foh0OpenForThreadIdAndDesiredAccess;
from .fThrowLastError import fThrowLastError;

def fu0ResumeForThreadIdAndGetCurrentCount(uThreadId):
  # A thread can be suspended multiple times. This function returns True if the thread is suspended 0 times after
  # returning.
  # Try to open the thread so we can resume it. This will throw an error if the
  # thread does not exists or cannot be accessed, so it will not return None.
  ohThread = foh0OpenForThreadIdAndDesiredAccess(uThreadId, THREAD_SUSPEND_RESUME);
  bSuccess = False;
  try:
    # We can open the thread: try to terminate it.
    u0CurrentCount = fu0ResumeForThreadHandleAndGetCurrentCount(ohThread);
    bSuccess = True;
  finally:
    # Only throw an exception if one isn't already being thrown:
    if not oKernel32DLL.CloseHandle(ohThread) and bSuccess:
      fThrowLastError("CloseHandle(%s)" % (repr(ohThread),));
  return u0CurrentCount;
